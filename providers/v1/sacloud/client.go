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
	"encoding/json"
	"errors"
	"strconv"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/find"
	v1 "github.com/sacloud/secretmanager-api-go/apis/v1"
	corev1 "k8s.io/api/core/v1"
)

const errNotImplemented = "not implemented"

type Client struct {
	client  SacloudClient
	vaultID string
}

type SacloudClient interface {
	Unveil(ctx context.Context, request v1.Unveil) (*v1.Unveil, error)
	List(ctx context.Context) ([]v1.Secret, error)
}

func (c *Client) GetSecret(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	if ref.Key == "" {
		return nil, errors.New("failed to get secret: no secret key provided")
	}
	secret, err := c.getSecret(ctx, ref)
	if err != nil {
		return nil, errors.New("get secret: " + err.Error())
	}

	return []byte(secret.Value), nil
}

func (c *Client) getSecret(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) (*v1.Unveil, error) {
	unveil := v1.Unveil{}
	if ref.Version != "" {
		version, err := strconv.Atoi(ref.Version)
		if err != nil {
			return nil, errors.New("failed to get secret: invalid version")
		}
		unveil = v1.Unveil{
			Name:    ref.Key,
			Version: v1.NewOptNilInt(version),
		}
	} else {
		unveil = v1.Unveil{
			Name: ref.Key,
		}
	}
	resUn, err := c.client.Unveil(ctx, unveil)
	if err != nil {
		return nil, errors.New("get secret: " + err.Error())
	}
	return resUn, nil
}
func (c *Client) PushSecret(ctx context.Context, secret *corev1.Secret, data esv1.PushSecretData) error {
	return errors.New(errNotImplemented)
}

func (c *Client) DeleteSecret(ctx context.Context, ref esv1.PushSecretRemoteRef) error {
	return errors.New(errNotImplemented)
}

func (c *Client) SecretExists(ctx context.Context, remoteRef esv1.PushSecretRemoteRef) (bool, error) {
	return false, nil
}

func (c *Client) Validate() (esv1.ValidationResult, error) {
	return esv1.ValidationResultUnknown, nil
}

func (c *Client) GetSecretMap(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	if ref.Key == "" {
		return nil, errors.New("failed to get secret: no secret key provided")
	}
	secrets, err := c.getSecret(ctx, ref)
	if err != nil {
		return nil, err
	}
	kv := make(map[string]json.RawMessage)
	if err = json.Unmarshal([]byte(secrets.Value), &kv); err != nil {
		return nil, errors.New("failed to unmarshal secret")
	}
	secretData := make(map[string][]byte)

	for k, v := range kv {
		var secVal string
		if err := json.Unmarshal(v, &secVal); err == nil {
			secretData[k] = []byte(secVal)
		} else {
			secretData[k] = v
		}
	}
	return secretData, nil
}

func (c *Client) GetAllSecrets(ctx context.Context, ref esv1.ExternalSecretFind) (map[string][]byte, error) {
	if esutils.IsNil(c.client) {
		return nil, errors.New("GetAllSecrets: client is nil")
	}
	matcher, err := find.New(*ref.Name)
	if err != nil {
		return nil, errors.New("GetAllSecrets: failed to initialize machine manager")
	}
	secrets, err := c.client.List(ctx)
	if err != nil {
		return nil, errors.New("GetAllSecrets: failed to list secrets")
	}
	secretMap := make(map[string][]byte)
	for _, secret := range secrets {
		if matcher.MatchName(secret.Name) {
			s, err := c.client.Unveil(ctx, v1.Unveil{
				Name: secret.Name,
			})
			if err != nil {
				return nil, errors.New("GetAllSecrets: failed to unveil secret")
			}
			secretMap[secret.Name] = []byte(s.Value)
		}
	}
	return esutils.ConvertKeys(ref.ConversionStrategy, secretMap)
}

func (c *Client) Close(ctx context.Context) error {
	return nil
}
