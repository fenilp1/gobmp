package message

import (
	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

// AttributeError reports a path attribute of a received UPDATE which gobmp
// could not decode. It is a diagnostic only: the route messages of the UPDATE
// keep the operation conveyed by BMP and this message never changes route state.
// Treat-as-withdraw (RFC 7606 §2) is the action of the router that received the
// UPDATE, which can count it in BMP statistics (RFC 7854 §4.8, types 11 and 12).
// Peer fields and Timestamp come from the per-peer header, as in
// RouteMirrorError.
type AttributeError struct {
	RouterHash  string `json:"router_hash"`
	RouterIP    string `json:"router_ip"`
	PeerHash    string `json:"peer_hash"`
	PeerRD      string `json:"peer_rd"`
	PeerIP      string `json:"peer_ip"`
	RemoteBGPID string `json:"remote_bgp_id"`
	PeerASN     uint32 `json:"peer_asn"`
	PeerType    uint8  `json:"peer_type"`
	Timestamp   string `json:"timestamp"`
	// AttributeType is the path attribute type code: 27 (PE Distinguisher
	// Labels), 36 (D-PATH), 40 (BGP Prefix-SID) or 128 (ATTR_SET).
	AttributeType uint8 `json:"attribute_type"`
	// Attribute is the attribute value exactly as received.
	Attribute []byte `json:"attribute"`
	// Error is the decoding error.
	Error string `json:"error"`
}

// produceAttributeError publishes one AttributeError for each malformed
// attribute type of update. It runs once per UPDATE, not once per route.
func (p *producer) produceAttributeError(ph *bmp.PerPeerHeader, update *bgp.Update) {
	if update == nil {
		return
	}
	for _, attrType := range []uint8{27, 36, 40, 128} {
		if err := update.BaseAttributes.MalformedAttributeError(attrType); err != nil {
			p.publishAttributeError(ph, attrType, firstAttributeValue(update, attrType), err)
		}
	}
}

// firstAttributeValue returns a copy of the value of the first attribute of type
// attrType, the one which was decoded (RFC 7606 §3(g)). It is never nil, so an
// empty attribute is published as "" instead of null.
func firstAttributeValue(update *bgp.Update, attrType uint8) []byte {
	for _, attr := range update.PathAttributes {
		if attr.AttributeType == attrType {
			return append([]byte{}, attr.Attribute...)
		}
	}
	return []byte{}
}

func (p *producer) publishAttributeError(ph *bmp.PerPeerHeader, attrType uint8, value []byte, decodeErr error) {
	m := AttributeError{
		RouterHash:    ph.Identity.RouterHash,
		RouterIP:      ph.Identity.RouterIP,
		PeerHash:      ph.GetPeerHash(),
		PeerRD:        ph.GetPeerDistinguisherString(),
		PeerIP:        ph.GetPeerAddrString(),
		RemoteBGPID:   ph.GetPeerBGPIDString(),
		PeerASN:       ph.PeerAS,
		PeerType:      uint8(ph.PeerType),
		Timestamp:     ph.GetPeerTimestamp(),
		AttributeType: attrType,
		Attribute:     value,
		Error:         decodeErr.Error(),
	}
	if err := p.marshalAndPublish(&m, bmp.AttributeErrorMsg, []byte(m.RouterHash)); err != nil {
		glog.Errorf("failed to publish attribute error message: %v", err)
	}
}
