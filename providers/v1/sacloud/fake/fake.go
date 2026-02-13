package fake

import (
	"context"

	v1 "github.com/sacloud/secretmanager-api-go/apis/v1"
)

type MockSacloudClient struct {
	FuncUnveil func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error)
	FuncList   func(ctx context.Context) ([]v1.Secret, error)
}

func (m MockSacloudClient) Unveil(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
	return m.FuncUnveil(ctx, request)
}

func (m MockSacloudClient) List(ctx context.Context) ([]v1.Secret, error) {
	return m.FuncList(ctx)
}
