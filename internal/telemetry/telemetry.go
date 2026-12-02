package telemetry

import (
	"context"
	"time"
)

type Span struct {
	name      string
	startTime time.Time
	ended     bool
}

func (s *Span) End() {
	if !s.ended {
		s.ended = true
	}
}

type spanKey struct{}

func StartSpan(ctx context.Context, name string, attrs ...Attribute) (context.Context, *Span, func()) {
	span := &Span{
		name:      name,
		startTime: time.Now(),
	}
	ctx = context.WithValue(ctx, spanKey{}, span)
	return ctx, span, func() { span.End() }
}

type Attribute struct {
	Key   string
	Value interface{}
}

func StringAttribute(key, value string) Attribute {
	return Attribute{Key: key, Value: value}
}

func IntAttribute(key string, value int) Attribute {
	return Attribute{Key: key, Value: value}
}

func Uint64Attribute(key string, value uint64) Attribute {
	return Attribute{Key: key, Value: value}
}

func GetSpan(ctx context.Context) *Span {
	if span, ok := ctx.Value(spanKey{}).(*Span); ok {
		return span
	}
	return nil
}