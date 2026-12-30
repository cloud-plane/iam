# METADATA
# description: The only policy another service needs.
package service.authorize

import data.common.permission

default allow := false

allow if permission.allowed(input.target.action, input.existing.resource)
