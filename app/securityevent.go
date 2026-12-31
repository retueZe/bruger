package app

import (
	"bruger/domain/entities"
	"bruger/ports"
	"context"
	"time"
)

const SecurityEventRetention = 90 * 24 * time.Hour

type RequestInfo struct {
	Ip        string
	UserAgent string
}

type requestInfoKey struct{}

func WithRequestInfo(ctx context.Context, info RequestInfo) context.Context {
	return context.WithValue(ctx, requestInfoKey{}, info)
}

// recordSecurityEvent fills in the ID and the request info of the event.
func recordSecurityEvent(ctx context.Context, tx ports.Transaction, random ports.Random, event entities.SecurityEvent) {
	info, _ := ctx.Value(requestInfoKey{}).(RequestInfo)
	event.Id = random.GenerateId()
	event.Ip = info.Ip
	event.UserAgent = info.UserAgent
	tx.SecurityEvent().Create(&event)
}
