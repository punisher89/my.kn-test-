package pilot

import (
	"encoding/binary"
	"golang.org/x/net/dns/dnsmessage"
	"time"
)

func smartCacheKey(raw []byte, id string) string {
	var q dnsmessage.Message
	if len(raw) > 512 || q.Unpack(raw) != nil || len(q.Questions) != 1 || len(q.Additionals) != 0 || len(q.Answers) != 0 || len(q.Authorities) != 0 ||
		q.CheckingDisabled || q.AuthenticData || !q.RecursionDesired {
		return ""
	}
	question := q.Questions[0]
	if question.Class != dnsmessage.ClassINET || question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA {
		return ""
	}
	return id + "\x00" + string(raw[2:])
}

func (d *smartDNSRuntime) cachedLocked(key string, id uint16, now time.Time) []byte {
	entry, ok := d.cache[key]
	if !ok {
		return nil
	}
	if !now.Before(entry.expires) {
		delete(d.cache, key)
		return nil
	}
	var reply dnsmessage.Message
	if reply.Unpack(entry.packet) != nil {
		delete(d.cache, key)
		return nil
	}
	age := uint32(now.Sub(entry.stored) / time.Second)
	for _, section := range [][]dnsmessage.Resource{reply.Answers, reply.Authorities, reply.Additionals} {
		for i := range section {
			section[i].Header.TTL -= min(section[i].Header.TTL, age)
		}
	}
	raw, err := reply.Pack()
	if err != nil {
		return nil
	}
	binary.BigEndian.PutUint16(raw, id)
	d.hits++
	return raw
}

func (d *smartDNSRuntime) storeLocked(key string, raw []byte, now time.Time) {
	var reply dnsmessage.Message
	if len(raw) > 4096 || reply.Unpack(raw) != nil || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) == 0 ||
		len(reply.Authorities) != 0 || len(reply.Additionals) != 0 {
		return
	}
	ttl := uint32(300)
	for _, rr := range reply.Answers {
		switch rr.Body.(type) {
		case *dnsmessage.AResource, *dnsmessage.AAAAResource, *dnsmessage.CNAMEResource:
		default:
			return
		}
		ttl = min(ttl, rr.Header.TTL)
	}
	if ttl == 0 {
		return
	}
	if len(d.cache) >= 128 {
		for key, entry := range d.cache {
			if !now.Before(entry.expires) {
				delete(d.cache, key)
			}
		}
		if len(d.cache) >= 128 {
			for key := range d.cache {
				delete(d.cache, key)
				break
			}
		}
	}
	d.cache[key] = smartCacheEntry{append([]byte(nil), raw...), now, now.Add(time.Duration(ttl) * time.Second)}
}
