import type { KeyProviderKind, RecoveryShare, RoleCapability } from '@zerotrust/sdk';

export interface SeededMemberCredentials {
  id: string;
  email: string;
  password: string;
  roleCapability: RoleCapability;
  roleDisplayName: string;
}

export interface SeededEmployee {
  id: string;
  employeeCode: string;
  fullName: string;
}

export interface SeededTenantManifest {
  id: string;
  name: string;
  keyProviderKind: KeyProviderKind;
  kmsEndpoint?: string | null;
  kmsKeyUri?: string | null;
  demoTenantIdpSecret?: string;
  members: SeededMemberCredentials[];
  employees: SeededEmployee[];
  recoveryShares: RecoveryShare[];
  healthRecordIds: string[];
}

export interface DemoSeedManifest {
  generatedAt: string;
  tenants: SeededTenantManifest[];
}

export interface KmsKeyStatusView {
  keyUri: string;
  enabled: boolean;
  backendKind: 'local' | 'azure-key-vault';
  algorithm: string;
}
