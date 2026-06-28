package com.identityprovider.permissions.engine;

import java.util.Set;
import java.util.UUID;

/**
 * Policy evaluation and cloud synchronisation interface.
 *
 * Two responsibilities:
 *   1. Evaluate — answer "does user X have permission Y on resource Z?"
 *   2. Sync    — propagate permission changes to cloud IAM providers (Phase 4)
 *
 * Implementations:
 *   LocalPolicyEngine     — evaluates against roles/permissions in the local DB (Phase 1-3)
 *   AwsPolicyAdapter      — syncs to AWS IAM (Phase 4)
 *   AzurePolicyAdapter    — syncs to Azure AD (Phase 4)
 *   GcpPolicyAdapter      — syncs to GCP IAM (Phase 4)
 *   FederatedPolicyEngine — delegates to all enabled adapters (Phase 4)
 */
public interface PolicyEngine {

    /**
     * Check if a user has a specific permission.
     *
     * @param userId     the user to check
     * @param permission the permission string (e.g. "files:read", "admin:users:write")
     * @param resource   optional resource qualifier (e.g. a specific S3 bucket ARN)
     * @return true if the user is allowed
     */
    boolean isAllowed(UUID userId, String permission, String resource);

    /**
     * Return all permissions for a user across all roles.
     * Expensive — cache the result if calling frequently.
     */
    Set<String> getEffectivePermissions(UUID userId);

    /**
     * Grant a permission to a user.
     * Implementations should sync this to cloud IAM providers (Phase 4).
     */
    void grant(UUID userId, String permission);

    /**
     * Revoke a permission from a user.
     * Sync'd to cloud IAM on revoke as well.
     */
    void revoke(UUID userId, String permission);

    /**
     * Sync all permissions for a user to all configured cloud IAM providers.
     * Called after bulk permission changes or during onboarding.
     *
     * @return a SyncResult describing which clouds succeeded or failed
     */
    SyncResult syncToCloud(UUID userId);

    record SyncResult(
            boolean awsSuccess,
            boolean azureSuccess,
            boolean gcpSuccess,
            String errorDetails
    ) {
        public boolean allSucceeded() {
            return awsSuccess && azureSuccess && gcpSuccess;
        }
    }
}
