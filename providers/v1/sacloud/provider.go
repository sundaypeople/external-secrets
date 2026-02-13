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

	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
	client "github.com/sacloud/api-client-go"
	"github.com/sacloud/saclient-go"
	sm "github.com/sacloud/secretmanager-api-go"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

// Provider satisfies the provider interface.
type Provider struct{}

//// Provider は、シークレットバックエンドとやり取りするための共通インターフェースです。
//type Provider interface {
//	// NewClient は、シークレットマネージャのプロバイダクライアントを構築します。
//	NewClient(ctx context.Context, store esv1.GenericStore, kube kclient.Client, namespace string) (esv1.SecretsClient, error)
//
//	// ValidateStore は、指定されたストアが有効かどうかをチェックします。
//	// プロバイダは警告とエラーの両方を返すことができます。
//	// 警告は、動作の非推奨や検証失敗ではないがユーザーに通知すべきメッセージを示すために使用されます。
//	ValidateStore(store esv1.GenericStore) (admission.Warnings, error)
//
//	// Capabilities は、プロバイダの機能（読み取り専用、書き込み専用、読み書き可能）を返します。
//	Capabilities() esv1.SecretStoreCapabilities
//}

func NewProvider() *Provider {
	return &Provider{}
}

func ProviderSpec() *esv1.SecretStoreProvider {
	return &esv1.SecretStoreProvider{
		Sacloud: &esv1.SacloudProvider{},
	}
}
func MaintenanceStatus() esv1.MaintenanceStatus {
	return esv1.MaintenanceStatusMaintained
}

func (p *Provider) NewClient(ctx context.Context, store esv1.GenericStore, kube kclient.Client, namespace string) (esv1.SecretsClient, error) {
	storeSpec := store.GetSpec()
	if storeSpec == nil || storeSpec.Provider == nil || storeSpec.Provider.Sacloud == nil {
		return nil, fmt.Errorf("provider is required")
	}
	storeSpecSacloud := storeSpec.Provider.Sacloud

	vaultID := storeSpecSacloud.ResourceID

	isClusterKind := store.GetObjectKind().GroupVersionKind().Kind == esv1.ClusterSecretStoreKind
	if isClusterKind && isReferentSpec(storeSpecSacloud) && namespace == "" {
		smClient, err := sm.NewClient(&saclient.Client{})
		if err != nil {
			return nil, errors.New("failed to create secretmanager client")
		}
		secOp := sm.NewSecretOp(smClient, vaultID)
		client := &Client{
			client:  secOp,
			vaultID: vaultID,
		}
		return client, nil
	}

	kind := store.GetObjectKind().GroupVersionKind().Kind
	AccessToken, err := resolvers.SecretKeyRef(
		ctx,
		kube,
		kind,
		namespace,
		&storeSpecSacloud.Auth.SecretRef.AccessKeyID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve access key secret: %w", err)
	}
	AccessTokenSecret, err := resolvers.SecretKeyRef(
		ctx,
		kube,
		kind,
		namespace,
		&storeSpecSacloud.Auth.SecretRef.AccessKeySecret,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve access key secret: %w", err)
	}

	callerOptions := &client.Options{
		AccessToken:       AccessToken,
		AccessTokenSecret: AccessTokenSecret,
	}

	theClient := &saclient.Client{}
	if err := theClient.CompatSettingsFromAPIClientOptions(callerOptions); err != nil {
		return nil, err
	}
	smClient, err := sm.NewClient(theClient)
	if err != nil {
		return nil, errors.New("failed to create client")
	}

	fmt.Printf("Debug: Connecting to VaultID: %s\n", storeSpec.Provider.Sacloud.ResourceID)
	secOp := sm.NewSecretOp(smClient, vaultID)
	client := &Client{
		client:  secOp,
		vaultID: vaultID,
	}
	return client, nil
}

func isReferentSpec(prov *esv1.SacloudProvider) bool {
	if prov.Auth.SecretRef != nil &&
		prov.Auth.SecretRef.AccessKeyID.Namespace == nil {
		return true
	}
	if prov.Auth.SecretRef.AccessKeySecret.Namespace == nil {
		return true
	}
	return false
}

func (p *Provider) ValidateStore(store esv1.GenericStore) (admission.Warnings, error) {
	if store == nil {
		return nil, errors.New("store is required")
	}
	storeSpec := store.GetSpec()
	sacloud := storeSpec.Provider.Sacloud
	if sacloud == nil {
		return nil, errors.New("sacloud is required")
	}
	if sacloud.ResourceID == "" {
		return nil, errors.New("resource ID is required")
	}
	ref := sacloud.Auth.SecretRef
	if err := esutils.ValidateReferentSecretSelector(store, ref.AccessKeyID); err != nil {
		return nil, errors.New("referential secret selector is required")
	}
	if err := esutils.ValidateReferentSecretSelector(store, ref.AccessKeySecret); err != nil {
		return nil, errors.New("referential secret selector is required")
	}

	return nil, nil
}

// Capabilities returns the provider supported capabilities (ReadOnly, WriteOnly, ReadWrite).
func (p *Provider) Capabilities() esv1.SecretStoreCapabilities {
	return esv1.SecretStoreReadOnly
}
