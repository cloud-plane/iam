# Protected policies (ADR 0049 section 9): every `allow` rule needs
# `account_access`, so one case per rule.
package test_account_access

import data.identity.api_key.create as api_key_create
import data.identity.api_key.update as api_key_update
import data.identity.auth_plugin.identity_link.create as auth_plugin_identity_link_create
import data.identity.auth_plugin.identity_link.delete as auth_plugin_identity_link_delete
import data.identity.credential.create as credential_create
import data.identity.credential.delete as credential_delete
import data.identity.credential.list as credential_list
import data.identity.credential.show as credential_show
import data.identity.credential.update as credential_update
import data.identity.domain_config.create as domain_config_create
import data.identity.domain_config.update as domain_config_update
import data.identity.federation.identity_provider.create as federation_identity_provider_create
import data.identity.federation.identity_provider.update as federation_identity_provider_update
import data.identity.k8s_auth.instance.create as k8s_auth_instance_create
import data.identity.k8s_auth.instance.update as k8s_auth_instance_update
import data.identity.mapping.ruleset.create as mapping_ruleset_create
import data.identity.mapping.ruleset.update as mapping_ruleset_update
import data.identity.oauth2.client.create as oauth2_client_create
import data.identity.oauth2.client.rotate_secret as oauth2_client_rotate_secret
import data.identity.oauth2.client.update as oauth2_client_update
import data.identity.oauth2.consent.delete as oauth2_consent_delete
import data.identity.oauth2.revocation.create as oauth2_revocation_create
import data.identity.os_ec2.create_credential as os_ec2_create_credential
import data.identity.os_ec2.read_credential as os_ec2_read_credential
import data.identity.service_grant.create as service_grant_create
import data.identity.service_grant.delete as service_grant_delete
import data.identity.trust.create as trust_create
import data.identity.trust.delete as trust_delete
import data.identity.user.application_credential.create as user_application_credential_create
import data.identity.user.passkey.register.finish as user_passkey_register_finish
import data.identity.user.passkey.register.start as user_passkey_register_start
import data.identity.user.update as user_update
import data.test_facts

# A user's own access token counts its roles on every resource only on the
# system, so the application is bound to the system.
as_app(case, scopes) := object.union(case, {"credentials": {
	"auth_type": "oauth2_access_token",
	"oauth2_scopes": scopes,
	"system": "all",
}})

credential_show_cases := [
	{"credentials": {"roles": ["admin"]}, "existing": {"credential": {"user_id": "u"}}},
	{"credentials": {"roles": [], "is_admin": true}, "existing": {"credential": {"user_id": "u"}}},
	{"credentials": {"roles": ["reader"], "system": "all", "user_id": "u"}, "existing": {"credential": {"user_id": "o"}}},
	{"credentials": {"roles": [], "user_id": "u"}, "existing": {"credential": {"user_id": "u"}}},
]

test_credential_show_account_access if {
	every case in credential_show_cases {
		credential_show.allow with input as test_facts.bound(case)
		not credential_show.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		credential_show.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

credential_list_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"credential": {}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"credential": {}}},
	{"credentials": {"roles": ["reader"], "system": "all", "user_id": "u"}, "target": {"credential": {}}},
	{"credentials": {"roles": [], "user_id": "u"}, "target": {"credential": {"user_id": "u"}}},
]

test_credential_list_account_access if {
	every case in credential_list_cases {
		credential_list.allow with input as test_facts.bound(case)
		not credential_list.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		credential_list.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

credential_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"credential": {}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"credential": {}}},
	{"credentials": {"roles": ["member"], "user_id": "u"}, "target": {"credential": {}}},
	{"credentials": {"roles": ["member"], "user_id": "u"}, "target": {"credential": {"user_id": "u"}}},
]

test_credential_create_account_access if {
	every case in credential_create_cases {
		credential_create.allow with input as test_facts.bound(case)
		not credential_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		credential_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

credential_update_cases := [
	{"credentials": {"roles": ["admin"]}, "existing": {"credential": {"user_id": "u"}}},
	{"credentials": {"roles": [], "is_admin": true}, "existing": {"credential": {"user_id": "u"}}},
	{"credentials": {"roles": ["member"], "user_id": "u"}, "target": {"credential": {}}, "existing": {"credential": {"user_id": "u"}}},
]

test_credential_update_account_access if {
	every case in credential_update_cases {
		credential_update.allow with input as test_facts.bound(case)
		not credential_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		credential_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

os_ec2_create_credential_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"user_id": "o"}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"user_id": "o"}},
	{"credentials": {"roles": ["member"], "user_id": "u"}, "target": {"user_id": "u"}},
]

test_os_ec2_create_credential_account_access if {
	every case in os_ec2_create_credential_cases {
		os_ec2_create_credential.allow with input as test_facts.bound(case)
		not os_ec2_create_credential.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		os_ec2_create_credential.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

os_ec2_read_credential_cases := [
	{"credentials": {"roles": ["admin"]}},
	{"credentials": {"roles": [], "is_admin": true}},
	{"credentials": {"roles": [], "user_id": "u"}, "target": {"user_id": "u"}},
	{"credentials": {"roles": [], "user_id": "u"}, "existing": {"user_id": "u"}},
]

test_os_ec2_read_credential_account_access if {
	every case in os_ec2_read_credential_cases {
		os_ec2_read_credential.allow with input as test_facts.bound(case)
		not os_ec2_read_credential.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		os_ec2_read_credential.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

user_passkey_register_start_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"id": "o", "user": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"id": "o", "user": {"domain_id": "d"}}},
	{"credentials": {"roles": [], "user_id": "u"}, "target": {"id": "u"}},
]

test_user_passkey_register_start_account_access if {
	every case in user_passkey_register_start_cases {
		user_passkey_register_start.allow with input as test_facts.bound(case)
		not user_passkey_register_start.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		user_passkey_register_start.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

user_passkey_register_finish_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"id": "o", "user": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"id": "o", "user": {"domain_id": "d"}}},
	{"credentials": {"roles": [], "user_id": "u"}, "target": {"id": "u"}},
]

test_user_passkey_register_finish_account_access if {
	every case in user_passkey_register_finish_cases {
		user_passkey_register_finish.allow with input as test_facts.bound(case)
		not user_passkey_register_finish.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		user_passkey_register_finish.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

user_application_credential_create_cases := [{"credentials": {"roles": [], "user_id": "u"}, "target": {"application_credential": {"user_id": "u"}}}]

test_user_application_credential_create_account_access if {
	every case in user_application_credential_create_cases {
		user_application_credential_create.allow with input as test_facts.bound(case)
		not user_application_credential_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		user_application_credential_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

api_key_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"api_key": {"domain_id": "d"}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"api_key": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"api_key": {"domain_id": "d"}}},
]

test_api_key_create_account_access if {
	every case in api_key_create_cases {
		api_key_create.allow with input as test_facts.bound(case)
		not api_key_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		api_key_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

api_key_update_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {}, "existing": {"api_key": {"domain_id": "d"}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {}, "existing": {"api_key": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {}, "existing": {"api_key": {"domain_id": "d"}}},
]

test_api_key_update_account_access if {
	every case in api_key_update_cases {
		api_key_update.allow with input as test_facts.bound(case)
		not api_key_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		api_key_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

oauth2_client_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"domain_id": "d", "oauth2_client": {}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"domain_id": "d", "oauth2_client": {}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"domain_id": "d", "oauth2_client": {}}},
]

test_oauth2_client_create_account_access if {
	every case in oauth2_client_create_cases {
		oauth2_client_create.allow with input as test_facts.bound(case)
		not oauth2_client_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		oauth2_client_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

oauth2_client_update_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"oauth2_client": {}}, "existing": {"oauth2_client": {"domain_id": "d", "confidential": true}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"oauth2_client": {}}, "existing": {"oauth2_client": {"domain_id": "d", "confidential": true}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"oauth2_client": {}}, "existing": {"oauth2_client": {"domain_id": "d", "confidential": true}}},
]

test_oauth2_client_update_account_access if {
	every case in oauth2_client_update_cases {
		oauth2_client_update.allow with input as test_facts.bound(case)
		not oauth2_client_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		oauth2_client_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

oauth2_client_rotate_secret_cases := [
	{"credentials": {"roles": ["admin"]}, "existing": {"oauth2_client": {"domain_id": "d", "confidential": true}}},
	{"credentials": {"roles": [], "is_admin": true}, "existing": {"oauth2_client": {"domain_id": "d", "confidential": true}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "existing": {"oauth2_client": {"domain_id": "d", "confidential": true}}},
]

test_oauth2_client_rotate_secret_account_access if {
	every case in oauth2_client_rotate_secret_cases {
		oauth2_client_rotate_secret.allow with input as test_facts.bound(case)
		not oauth2_client_rotate_secret.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		oauth2_client_rotate_secret.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

oauth2_consent_delete_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"user_id": "o"}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"user_id": "o"}},
	{"credentials": {"roles": [], "user_id": "u"}, "target": {"user_id": "u"}},
]

test_oauth2_consent_delete_account_access if {
	every case in oauth2_consent_delete_cases {
		oauth2_consent_delete.allow with input as test_facts.bound(case)
		not oauth2_consent_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		oauth2_consent_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

oauth2_revocation_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"domain_id": "o"}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"domain_id": "o"}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"domain_id": "d"}},
]

test_oauth2_revocation_create_account_access if {
	every case in oauth2_revocation_create_cases {
		oauth2_revocation_create.allow with input as test_facts.bound(case)
		not oauth2_revocation_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		oauth2_revocation_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

trust_create_cases := [{"credentials": {"roles": [], "user_id": "u"}, "target": {"trust": {"trustor_user_id": "u"}}}]

test_trust_create_account_access if {
	every case in trust_create_cases {
		trust_create.allow with input as test_facts.bound(case)
		not trust_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		trust_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

trust_delete_cases := [
	{"credentials": {"roles": ["admin"]}, "existing": {"trust": {}}},
	{"credentials": {"roles": [], "is_admin": true}, "existing": {"trust": {}}},
	{"credentials": {"roles": [], "user_id": "u"}, "existing": {"trust": {"trustor_user_id": "u"}}},
]

test_trust_delete_account_access if {
	every case in trust_delete_cases {
		trust_delete.allow with input as test_facts.bound(case)
		not trust_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		trust_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

service_grant_create_cases := [{"credentials": {"roles": [], "user_id": "u"}, "target": {"service_grant": {}}}]

test_service_grant_create_account_access if {
	every case in service_grant_create_cases {
		service_grant_create.allow with input as test_facts.bound(case)
		not service_grant_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		service_grant_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

service_grant_delete_cases := [
	{"credentials": {"roles": ["admin"]}, "existing": {"service_grant": {"grantor_user_id": "o", "domain_id": "d", "target": {"project_id": "p"}}}},
	{"credentials": {"roles": [], "is_admin": true}, "existing": {"service_grant": {"grantor_user_id": "o", "domain_id": "d", "target": {"project_id": "p"}}}},
	{"credentials": {"roles": [], "user_id": "u"}, "existing": {"service_grant": {"grantor_user_id": "u"}}},
	{"credentials": {"roles": ["manager"], "user_id": "u", "project_id": "p"}, "existing": {"service_grant": {"grantor_user_id": "o", "domain_id": "d", "target": {"project_id": "p"}}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "existing": {"service_grant": {"grantor_user_id": "o", "domain_id": "d", "target": {"project_id": "p"}}}},
]

test_service_grant_delete_account_access if {
	every case in service_grant_delete_cases {
		service_grant_delete.allow with input as test_facts.bound(case)
		not service_grant_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		service_grant_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

user_update_cases := [
	{"credentials": {"roles": ["admin"], "user_id": "u"}, "target": {"user": {"name": "n"}}, "existing": {"user": {"id": "u", "domain_id": "d"}}},
	{"credentials": {"roles": [], "is_admin": true, "user_id": "u"}, "target": {"user": {"name": "n"}}, "existing": {"user": {"id": "u", "domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d", "user_id": "u"}, "target": {"user": {"name": "n"}}, "existing": {"user": {"id": "u", "domain_id": "d"}}},
]

test_user_update_account_access if {
	every case in user_update_cases {
		user_update.allow with input as test_facts.bound(case)
		not user_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		user_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

auth_plugin_identity_link_create_cases := [
	{"credentials": {"roles": [], "is_admin": true}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
	{"credentials": {"roles": ["admin"], "system": "all"}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
	{"credentials": {"roles": ["admin"], "domain_id": "d"}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
]

test_auth_plugin_identity_link_create_account_access if {
	every case in auth_plugin_identity_link_create_cases {
		auth_plugin_identity_link_create.allow with input as test_facts.bound(case)
		not auth_plugin_identity_link_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		auth_plugin_identity_link_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

auth_plugin_identity_link_delete_cases := [
	{"credentials": {"roles": [], "is_admin": true}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
	{"credentials": {"roles": ["admin"], "system": "all"}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
	{"credentials": {"roles": ["admin"], "domain_id": "d"}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"identity_link": {"is_system": false, "domain_id": "d"}}},
]

test_auth_plugin_identity_link_delete_account_access if {
	every case in auth_plugin_identity_link_delete_cases {
		auth_plugin_identity_link_delete.allow with input as test_facts.bound(case)
		not auth_plugin_identity_link_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		auth_plugin_identity_link_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

federation_identity_provider_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"identity_provider": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"identity_provider": {"domain_id": "d"}}},
]

test_federation_identity_provider_create_account_access if {
	every case in federation_identity_provider_create_cases {
		federation_identity_provider_create.allow with input as test_facts.bound(case)
		not federation_identity_provider_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		federation_identity_provider_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

k8s_auth_instance_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"instance": {"domain_id": "d"}}, "existing": {"instance": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"instance": {"domain_id": "d"}}, "existing": {"instance": {"domain_id": "d"}}},
]

test_k8s_auth_instance_create_account_access if {
	every case in k8s_auth_instance_create_cases {
		k8s_auth_instance_create.allow with input as test_facts.bound(case)
		not k8s_auth_instance_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		k8s_auth_instance_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

mapping_ruleset_create_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"mapping": {"domain_id": "d"}}, "existing": {"mapping": {"domain_id": "d"}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"mapping": {"domain_id": "d"}}, "existing": {"mapping": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"mapping": {"domain_id": "d"}}, "existing": {"mapping": {"domain_id": "d"}}},
]

test_mapping_ruleset_create_account_access if {
	every case in mapping_ruleset_create_cases {
		mapping_ruleset_create.allow with input as test_facts.bound(case)
		not mapping_ruleset_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		mapping_ruleset_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

domain_config_create_cases := [
	{"credentials": {"roles": [], "is_admin": true}, "target": {"domain_id": "d", "config": {}}},
	{"credentials": {"roles": ["admin"], "system": "all"}, "target": {"domain_id": "d", "config": {}}},
	{"credentials": {"roles": ["admin"]}, "target": {"domain_id": "d", "config": {}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"domain_id": "d", "config": {}}},
]

test_domain_config_create_account_access if {
	every case in domain_config_create_cases {
		domain_config_create.allow with input as test_facts.bound(case)
		not domain_config_create.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		domain_config_create.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

federation_identity_provider_update_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"identity_provider": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"identity_provider": {"domain_id": "d"}}},
]

test_federation_identity_provider_update_account_access if {
	every case in federation_identity_provider_update_cases {
		federation_identity_provider_update.allow with input as test_facts.bound(case)
		not federation_identity_provider_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		federation_identity_provider_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

k8s_auth_instance_update_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"instance": {"domain_id": "d"}}, "existing": {"instance": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"instance": {"domain_id": "d"}}, "existing": {"instance": {"domain_id": "d"}}},
]

test_k8s_auth_instance_update_account_access if {
	every case in k8s_auth_instance_update_cases {
		k8s_auth_instance_update.allow with input as test_facts.bound(case)
		not k8s_auth_instance_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		k8s_auth_instance_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

mapping_ruleset_update_cases := [
	{"credentials": {"roles": ["admin"]}, "target": {"mapping": {"domain_id": "d"}}, "existing": {"mapping": {"domain_id": "d"}}},
	{"credentials": {"roles": [], "is_admin": true}, "target": {"mapping": {"domain_id": "d"}}, "existing": {"mapping": {"domain_id": "d"}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"mapping": {"domain_id": "d"}}, "existing": {"mapping": {"domain_id": "d"}}},
]

test_mapping_ruleset_update_account_access if {
	every case in mapping_ruleset_update_cases {
		mapping_ruleset_update.allow with input as test_facts.bound(case)
		not mapping_ruleset_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		mapping_ruleset_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

domain_config_update_cases := [
	{"credentials": {"roles": [], "is_admin": true}, "target": {"domain_id": "d", "config": {}}},
	{"credentials": {"roles": ["admin"], "system": "all"}, "target": {"domain_id": "d", "config": {}}},
	{"credentials": {"roles": ["admin"]}, "target": {"domain_id": "d", "config": {}}},
	{"credentials": {"roles": ["manager"], "domain_id": "d"}, "target": {"domain_id": "d", "config": {}}},
]

test_domain_config_update_account_access if {
	every case in domain_config_update_cases {
		domain_config_update.allow with input as test_facts.bound(case)
		not domain_config_update.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		domain_config_update.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}

credential_delete_cases := [
	{"credentials": {"roles": ["admin"]}, "existing": {"credential": {"user_id": "u", "project_id": "p"}}},
	{"credentials": {"roles": [], "is_admin": true}, "existing": {"credential": {"user_id": "u", "project_id": "p"}}},
	{"credentials": {"roles": ["member"], "user_id": "u"}, "existing": {"credential": {"user_id": "u", "project_id": "p"}}},
	{"credentials": {"roles": ["member"], "user_id": "u", "is_delegated": true, "delegated_project_id": "p", "project_id": "p"}, "existing": {"credential": {"user_id": "u", "project_id": "p"}}},
]

test_credential_delete_account_access if {
	every case in credential_delete_cases {
		credential_delete.allow with input as test_facts.bound(case)
		not credential_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api"]))
		credential_delete.allow with input as test_facts.bound(as_app(case, ["openstack:api", "openstack:account"]))
	}
}
