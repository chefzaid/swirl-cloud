#!/usr/bin/env bash
# shellcheck disable=SC2034 # Validation errors are read by scripts that source this library.

# Validates the administrator identity provisioned in the Keycloak realm. Callers
# read SSO_ADMIN_VALIDATION_ERROR and decide whether a failure warns or aborts.

SSO_ADMIN_VALIDATION_ERROR=""
# The predictable passwords both realms refuse (scripts/generate-password-blacklist.py).
SSO_ADMIN_PASSWORD_BLACKLIST="${SSO_ADMIN_PASSWORD_BLACKLIST:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/k8s/files/password-blacklist.txt}"

sso_admin_validate_username() {
    local username="$1"
    SSO_ADMIN_VALIDATION_ERROR=""

    if (( ${#username} < 3 || ${#username} > 128 )); then
        SSO_ADMIN_VALIDATION_ERROR="The administrator login must be between 3 and 128 characters."
        return 1
    fi
    if [[ "$username" == *".."* || "$username" == *. ]]; then
        SSO_ADMIN_VALIDATION_ERROR="The administrator login cannot contain consecutive dots or end with a dot."
        return 1
    fi

    if [[ "$username" == *"@"* ]]; then
        if [[ "${username%%@*}" == *. ]]; then
            SSO_ADMIN_VALIDATION_ERROR="The email login cannot contain a local part that ends with a dot."
            return 1
        fi
        if [[ ! "$username" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,63}$ ]]; then
            SSO_ADMIN_VALIDATION_ERROR="Use a valid email address or a username containing only letters, digits, dot, underscore, and hyphen."
            return 1
        fi
    elif [[ ! "$username" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$ ]]; then
        SSO_ADMIN_VALIDATION_ERROR="The administrator login must start with a letter or digit and contain only letters, digits, dot, underscore, and hyphen."
        return 1
    fi
}

sso_admin_validate_password() {
    local password="$1"
    local username="$2"
    SSO_ADMIN_VALIDATION_ERROR=""

    if (( ${#password} < 12 )); then
        SSO_ADMIN_VALIDATION_ERROR="The administrator password must contain at least 12 characters."
        return 1
    fi
    if [[ "$password" =~ [[:cntrl:]] ]]; then
        SSO_ADMIN_VALIDATION_ERROR="The administrator password cannot contain control characters."
        return 1
    fi
    if [[ ! "$password" =~ [[:lower:]] || ! "$password" =~ [[:upper:]] ||
          ! "$password" =~ [[:digit:]] || ! "$password" =~ [^[:alnum:]] ]]; then
        SSO_ADMIN_VALIDATION_ERROR="The administrator password must include lowercase, uppercase, numeric, and special characters."
        return 1
    fi
    if [[ "${password,,}" == "${username,,}" ]]; then
        SSO_ADMIN_VALIDATION_ERROR="The administrator password cannot equal the login."
        return 1
    fi
    # Keycloak would refuse it when creating the account, mid-installation.
    # The list names the organization by placeholder (rendering puts in its slug), so
    # a password that starts with the slug is also looked up in its placeholder form.
    local organization="${ORGANIZATION_SLUG:-}" lowered="${password,,}" named="${password,,}"
    organization="${organization,,}"
    if [[ -n "$organization" && "$lowered" == "$organization"* ]]; then
        named="__ORGANIZATION_SLUG__${lowered#"$organization"}"
    fi
    if [[ -r "$SSO_ADMIN_PASSWORD_BLACKLIST" ]] && grep -Fxq -e "$lowered" -e "$named" -- "$SSO_ADMIN_PASSWORD_BLACKLIST"; then
        SSO_ADMIN_VALIDATION_ERROR="The administrator password is too predictable (a word, a year or count, and a symbol); choose another."
        return 1
    fi
}

sso_admin_primary_email() {
    local username="$1"
    local platform_domain="${2:-${PLATFORM_DOMAIN:-}}"
    if [[ "$username" == *"@"* ]]; then
        printf '%s\n' "$username"
    else
        [[ -n "$platform_domain" ]] || return 1
        printf '%s@%s\n' "$username" "$platform_domain"
    fi
}
