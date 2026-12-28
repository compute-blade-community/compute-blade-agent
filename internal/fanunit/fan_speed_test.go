package fanunit

import (
	"context"
	"testing"
	"time"

	"github.com/compute-blade-community/compute-blade-agent/pkg/events"
	"github.com/compute-blade-community/compute-blade-agent/pkg/smartfanunit"
)

type readyEventBus struct {
	events.EventBus
	subscribed chan struct{}
}

func (bus readyEventBus) Subscribe(topic string, size int, filter func(any) bool) events.Subscriber {
	// Allow a test to queue an LED command and a speed request without drops.
	sub := bus.EventBus.Subscribe(topic, size+1, filter)
	bus.subscribed <- struct{}{}
	return sub
}

func TestUpdateFanSpeedIgnoresLEDCommands(t *testing.T) {
	const leftTopic, rightTopic = "left:in", "right:in"
	for _, topics := range []struct{ high, low string }{
		{leftTopic, rightTopic},
		{rightTopic, leftTopic},
	} {
		t.Run(topics.high, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			bus := readyEventBus{EventBus: events.New(), subscribed: make(chan struct{}, 2)}
			targets := make(chan uint8, 4)
			done := make(chan struct{})
			go func() {
				defer close(done)
				UpdateFanSpeed(ctx, bus, leftTopic, rightTopic, func(percent uint8) error {
					targets <- percent
					return nil
				})
			}()
			defer func() {
				cancel()
				<-done
			}()

			for range 2 {
				select {
				case <-bus.subscribed:
				case <-ctx.Done():
					t.Fatal("fan speed handler did not subscribe")
				}
			}
			expectTarget := func(want uint8) {
				t.Helper()
				select {
				case got := <-targets:
					if got != want {
						t.Fatalf("fan target = %d%%, want %d%%", got, want)
					}
				case <-ctx.Done():
					t.Fatalf("did not receive fan target %d%%", want)
				}
			}

			bus.Publish(topics.high, (&smartfanunit.SetFanSpeedPercentPacket{Percent: 80}).Packet())
			expectTarget(80)
			bus.Publish(topics.low, (&smartfanunit.SetFanSpeedPercentPacket{Percent: 30}).Packet())
			expectTarget(80)
			bus.Publish(topics.high, (&smartfanunit.SetLEDPacket{}).Packet())
			bus.Publish(topics.high, (&smartfanunit.SetFanSpeedPercentPacket{Percent: 70}).Packet())
			expectTarget(70)
		})
	}
}
