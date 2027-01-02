package test_application_credential_delete

import data.identity.user.application_credential.delete

test_admin_allowed if {
	delete.allow with input as {"credentials": {"is_admin": true}, "existing": {"application_credential": {"user_id": "uid"}}}
}

test_owner_allowed if {
	delete.allow with input as {"credentials": {"user_id": "uid"}, "existing": {"application_credential": {"user_id": "uid"}}}
}

test_non_owner_forbidden if {
	not delete.allow with input as {"credentials": {"user_id": "other", "roles": []}, "existing": {"application_credential": {"user_id": "uid"}}}
}

test_non_owner_violation if {
	v := delete.violation with input as {"credentials": {"user_id": "other", "roles": []}, "existing": {"application_credential": {"user_id": "uid"}}}
	count(v) == 1
	some e in v
	e.field == "user_id"
}

test_restricted_app_cred_forbidden if {
	not delete.allow with input as {"credentials": {"user_id": "uid", "is_delegated": true, "auth_type": "application_credential", "unrestricted": false}, "existing": {"application_credential": {"user_id": "uid"}}}
}

test_unrestricted_app_cred_allowed if {
	delete.allow with input as {"credentials": {"user_id": "uid", "is_delegated": true, "auth_type": "application_credential", "unrestricted": true}, "existing": {"application_credential": {"user_id": "uid"}}}
}
