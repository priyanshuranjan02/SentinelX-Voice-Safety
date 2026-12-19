-- Reject direct or transitive role membership edges involving application roles.
-- NOINHERIT does not prohibit SET ROLE, so these roles must not participate in
-- any membership path. This psql fragment is safe standalone and when included.
\set ON_ERROR_STOP on
DO $$
DECLARE
    application_role record;
    current_role_oid oid;
    has_membership_path boolean;
BEGIN
    FOR application_role IN
        SELECT rolname, oid
        FROM pg_roles
        WHERE rolname = ANY(ARRAY[
            'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
            'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
        ])
    LOOP
        current_role_oid := application_role.oid;
        WITH RECURSIVE membership_component(role_oid) AS (
            SELECT current_role_oid
            UNION
            SELECT CASE
                WHEN membership.member = membership_component.role_oid THEN membership.roleid
                ELSE membership.member
            END
            FROM membership_component
            JOIN pg_auth_members AS membership
              ON membership.member = membership_component.role_oid
              OR membership.roleid = membership_component.role_oid
        )
        SELECT EXISTS (
            SELECT 1 FROM membership_component
            WHERE role_oid <> current_role_oid
        ) INTO has_membership_path;

        IF has_membership_path THEN
            RAISE EXCEPTION 'application role % participates in a direct or transitive role membership path',
                application_role.rolname;
        END IF;
    END LOOP;
END $$;
