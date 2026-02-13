/*
Copyright © 2025 ESO Maintainer Team

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package sacloud

import (
	"context"
	"errors"
	"fmt"
	"testing"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/sacloud/fake"
	v1 "github.com/sacloud/secretmanager-api-go/apis/v1"
	"github.com/stretchr/testify/assert"
)

func TestGetSecret(t *testing.T) {
	tests := []struct {
		name      string
		ref       esv1.ExternalSecretDataRemoteRef
		mockSetup func(t *testing.T, m *fake.MockSacloudClient)
		want      []byte
		wantErr   error
	}{
		{
			name: "Success not with version",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					assert.Equal(t, v1.OptNilInt{Value: 0, Set: false, Null: false}, request.Version)
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(1),
						Value:   "test",
					}, nil
				}
			},
			want:    []byte("test"),
			wantErr: nil,
		},
		{
			name: "Success With Version",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "2",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					assert.Equal(t, "test", request.Name)

					if assert.NotNil(t, request.Version) {
						assert.Equal(t, v1.NewOptNilInt(2), request.Version)
					}
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(2),
						Value:   "test",
					}, nil
				}
			},
			want:    []byte("test"),
			wantErr: nil,
		},
		{
			name: "success multikv",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "1",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(1),
						Value:   "{\"foo\":{\"bar\":\"baz\"}, \"qux\": \"qu\\\"z\"}",
					}, nil
				}
			},
			want:    []byte("{\"foo\":{\"bar\":\"baz\"}, \"qux\": \"qu\\\"z\"}"),
			wantErr: nil,
		},
		{
			name: "error Unveil",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "1",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return nil, errors.New("mock error")
				}
			},
			want:    nil,
			wantErr: errors.New("get secret: failed to retrieve secret: mock error"),
		},
		{
			name: "error invalid version",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "aaa",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
			},
			want:    nil,
			wantErr: errors.New("get secret: failed to get secret: invalid version"),
		},
		{
			name: "error key is empty",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
			},
			want:    nil,
			wantErr: errors.New("failed to get secret: no secret key provided"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			mock := &fake.MockSacloudClient{}
			if tt.mockSetup != nil {
				tt.mockSetup(t, mock)
			}
			client := Client{
				client: mock,
			}
			got, err := client.GetSecret(ctx, tt.ref)

			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantErr, err)
		})
	}
}

func TestGetSecretMap(t *testing.T) {
	tests := []struct {
		name      string
		ref       esv1.ExternalSecretDataRemoteRef
		mockSetup func(t *testing.T, m *fake.MockSacloudClient)
		want      map[string][]byte
		wantErr   error
	}{
		{
			name: "Success",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(1),
						Value:   "{\"foo\":{\"bar\":\"baz\"}, \"qux\": \"qu\\\"z\"}",
					}, nil
				}
			},
			want: map[string][]byte{
				"foo": []byte(`{"bar":"baz"}`),
				"qux": []byte(`qu"z`),
			},
			wantErr: nil,
		},
		{
			name: "Success type違い",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					jsonStr := `{
					 "jsonVal": {"sub":"val"},
					 "strVal": "my-string",
					 "intVal": 123,
					 "boolVal": true
				  }`
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(1),
						Value:   jsonStr,
					}, nil
				}
			},
			want: map[string][]byte{
				"jsonVal": []byte(`{"sub":"val"}`),
				"strVal":  []byte(`my-string`),
				"intVal":  []byte(`123`),
				"boolVal": []byte(`true`),
			},
			wantErr: nil,
		},
		{
			name: "error string",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "1",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(1),
						Value:   "aaa",
					}, nil
				}
			},
			want:    nil,
			wantErr: errors.New("failed to unmarshal secret"),
		},
		{
			name: "error json unmarshal",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "1",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return &v1.Unveil{
						Name:    "test",
						Version: v1.NewOptNilInt(1),
						Value:   "aaa: aaaa: aaa",
					}, nil
				}
			},
			want:    nil,
			wantErr: errors.New("failed to unmarshal secret"),
		},
		{
			name: "error Unveil",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test",
				Version: "1",
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return nil, errors.New("mock error")
				}
			},
			want:    nil,
			wantErr: errors.New("get secret: mock error"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			mock := &fake.MockSacloudClient{}
			if tt.mockSetup != nil {
				tt.mockSetup(t, mock)
			}
			client := Client{
				client: mock,
			}

			got, err := client.GetSecretMap(ctx, tt.ref)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantErr, err)
		})
	}
}

func TestGetSecretAll(t *testing.T) {
	tests := []struct {
		name      string
		ref       esv1.ExternalSecretFind
		mockSetup func(t *testing.T, m *fake.MockSacloudClient)
		want      map[string][]byte
		wantErr   error
	}{
		{
			name: "Success",
			ref: esv1.ExternalSecretFind{
				Name: &esv1.FindName{
					RegExp: "test",
				},
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					switch request.Name {
					case "test":
						return &v1.Unveil{
							Name:    "test",
							Version: v1.NewOptNilInt(1),
							Value:   "aaaa",
						}, nil
					case "test-aaa":
						return &v1.Unveil{
							Name:    "test-aaa",
							Version: v1.NewOptNilInt(1),
							Value:   "bbb",
						}, nil
					case "not-include":
						return &v1.Unveil{
							Name:    "not-include",
							Version: v1.NewOptNilInt(1),
							Value:   "String",
						}, nil
					default:
						return nil, fmt.Errorf("secret not found: %s", request.Name)
					}
				}
				m.FuncList = func(ctx context.Context) ([]v1.Secret, error) {
					return []v1.Secret{
						{
							Name:          "test",
							LatestVersion: 1,
						},
						{
							Name:          "test-aaa",
							LatestVersion: 2,
						},
						{
							Name:          "not-include",
							LatestVersion: 1,
						},
					}, nil
				}
			},
			want: map[string][]byte{
				"test":     []byte("aaaa"),
				"test-aaa": []byte("bbb"),
			},
			wantErr: nil,
		},
		{
			name: "Success",
			ref: esv1.ExternalSecretFind{
				Name: &esv1.FindName{
					RegExp: "",
				},
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					switch request.Name {
					case "test":
						return &v1.Unveil{
							Name:    "test",
							Version: v1.NewOptNilInt(1),
							Value:   "aaaa",
						}, nil
					case "test-aaa":
						return &v1.Unveil{
							Name:    "test-aaa",
							Version: v1.NewOptNilInt(1),
							Value:   "bbb",
						}, nil
					case "not-include":
						return &v1.Unveil{
							Name:    "not-include",
							Version: v1.NewOptNilInt(1),
							Value:   "String",
						}, nil
					default:
						return nil, fmt.Errorf("secret not found: %s", request.Name)
					}
				}
				m.FuncList = func(ctx context.Context) ([]v1.Secret, error) {
					return []v1.Secret{
						{
							Name:          "test",
							LatestVersion: 1,
						},
						{
							Name:          "test-aaa",
							LatestVersion: 2,
						},
						{
							Name:          "not-include",
							LatestVersion: 1,
						},
					}, nil
				}
			},
			want: map[string][]byte{
				"test":        []byte("aaaa"),
				"test-aaa":    []byte("bbb"),
				"not-include": []byte("String"),
			},
			wantErr: nil,
		},
		{
			name: "error not work list",
			ref: esv1.ExternalSecretFind{
				Name: &esv1.FindName{
					RegExp: "not-match",
				},
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncList = func(ctx context.Context) ([]v1.Secret, error) {
					return nil, errors.New("mock error")
				}
			},
			want:    nil,
			wantErr: errors.New("GetAllSecrets: failed to list secrets"),
		},
		{
			name: "success no match error Unveil",
			ref: esv1.ExternalSecretFind{
				Name: &esv1.FindName{
					RegExp: "not-match",
				},
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return nil, errors.New("mock error")
				}
				m.FuncList = func(ctx context.Context) ([]v1.Secret, error) {
					return []v1.Secret{
						{
							Name:          "test",
							LatestVersion: 1,
						},
					}, nil
				}
			},
			want:    map[string][]uint8{},
			wantErr: nil,
		},
		{
			name: "error no match error Unveil",
			ref: esv1.ExternalSecretFind{
				Name: &esv1.FindName{
					RegExp: "",
				},
			},
			mockSetup: func(t *testing.T, m *fake.MockSacloudClient) {
				m.FuncUnveil = func(ctx context.Context, request v1.Unveil) (*v1.Unveil, error) {
					return nil, errors.New("mock error")
				}
				m.FuncList = func(ctx context.Context) ([]v1.Secret, error) {
					return []v1.Secret{
						{
							Name:          "test",
							LatestVersion: 1,
						},
					}, nil
				}
			},
			want:    nil,
			wantErr: errors.New("GetAllSecrets: failed to unveil secret"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			mock := &fake.MockSacloudClient{}
			if tt.mockSetup != nil {
				tt.mockSetup(t, mock)
			}
			client := Client{
				client: mock,
			}
			got, err := client.GetAllSecrets(ctx, tt.ref)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantErr, err)
		})
	}
}
