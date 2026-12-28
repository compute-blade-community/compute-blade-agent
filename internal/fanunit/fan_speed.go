package fanunit

import (
	"context"

	"github.com/compute-blade-community/compute-blade-agent/pkg/events"
	"github.com/compute-blade-community/compute-blade-agent/pkg/smartfanunit"
	"github.com/compute-blade-community/compute-blade-agent/pkg/smartfanunit/proto"
)

// UpdateFanSpeed applies the higher of the two blades' latest speed requests.
func UpdateFanSpeed(ctx context.Context, bus events.EventBus, leftTopic, rightTopic string, setFanPercent func(uint8) error) error {
	matchSpeed := smartfanunit.MatchCmd(smartfanunit.CmdSetFanSpeedPercent)
	subLeft := bus.Subscribe(leftTopic, 1, matchSpeed)
	defer subLeft.Unsubscribe()
	subRight := bus.Subscribe(rightTopic, 1, matchSpeed)
	defer subRight.Unsubscribe()

	var pkt smartfanunit.SetFanSpeedPercentPacket
	var left, right uint8
	for {
		select {
		case msg := <-subLeft.C():
			pkt.FromPacket(msg.(proto.Packet))
			left = pkt.Percent
		case msg := <-subRight.C():
			pkt.FromPacket(msg.(proto.Packet))
			right = pkt.Percent
		case <-ctx.Done():
			return nil
		}

		setFanPercent(max(left, right))
	}
}
