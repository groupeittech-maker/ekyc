#!/usr/bin/env bash
# guard-env.sh — protects persistent secrets in /var/www/ekyc/.env.
#
# WHY: some .env values are woven into persisted data and must NEVER rotate
# silently:
#   EKYC_KEK            encrypts stored biometric artifacts — rotating it makes
#                       every archived document UNREADABLE forever.
#   EKYC_JWT_SECRET     HMAC key of stored tenant secret hashes — rotating it
#                       locks out every API client ("Invalid client credentials").
#   POSTGRES_PASSWORD   baked into the postgres data volume at first init —
#                       rotating it breaks DB auth on next restart.
#   EKYC_ADMIN_API_KEY  used by admin integrations.
#
# Usage:
#   guard-env.sh backup               snapshot .env + record fingerprints of a
#                                     verified-good state (run once, and after
#                                     any intentional rotation)
#   guard-env.sh merge <candidate>    write a new .env from <candidate> while
#                                     preserving the critical keys of the
#                                     current one — then run checks
#   guard-env.sh check                verify coherence: fingerprint drift,
#                                     DATABASE_URL password match, postgres
#                                     authentication probe
#
# Exit code 0 = coherent, 1 = drift or failure (message explains remediation).
# To rotate intentionally: update .env, re-enrol/re-hash what depends on the
# rotated secret, then `guard-env.sh backup` to bless the new state.
set -euo pipefail

APP_DIR="${APP_DIR:-/var/www/ekyc}"
ENV_FILE="$APP_DIR/.env"
STATE_DIR="$APP_DIR/.guard"
FINGERPRINTS="$STATE_DIR/critical.sha256"
CANARY="$STATE_DIR/jwt.canary"

CRITICAL_KEYS="EKYC_KEK EKYC_JWT_SECRET POSTGRES_PASSWORD EKYC_ADMIN_API_KEY"

getval() { grep -E "^$1=" "$2" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true; }

fingerprint() {
    local file="$1" out="" v
    for k in $CRITICAL_KEYS; do
        v=$(getval "$k" "$file")
        if [ -n "$v" ]; then
            out+="$k=$(printf '%s' "$v" | sha256sum | cut -c1-16)\n"
        fi
    done
    printf '%b' "$out"
}

jwt_canary() {
    # HMAC of a fixed probe with the current jwt — detects drift of the key
    # that protects tenant client-secret hashes, without storing the jwt.
    printf 'trusdy-guard-canary' | openssl dgst -sha256 -hmac "$1" | awk '{print substr($NF,1,32)}'
}

cmd_backup() {
    [ -f "$ENV_FILE" ] || { echo "erreur: $ENV_FILE absent" >&2; exit 1; }
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
    cp -a "$ENV_FILE" "$STATE_DIR/.env.$(date +%Y%m%d-%H%M%S).bak"
    fingerprint "$ENV_FILE" > "$FINGERPRINTS"
    jwt="$(getval EKYC_JWT_SECRET "$ENV_FILE")"
    if [ -n "$jwt" ]; then jwt_canary "$jwt" > "$CANARY"; fi
    chmod 600 "$FINGERPRINTS" "$CANARY" 2>/dev/null || true
    echo "backup: etat de reference enregistre ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
    ls -1 "$STATE_DIR"/.env.*.bak | tail -1
}

cmd_merge() {
    local candidate="$1" merged
    [ -f "$candidate" ] || { echo "erreur: candidat '$candidate' introuvable" >&2; exit 1; }
    [ -f "$ENV_FILE" ] || { echo "pas de .env existant — installation initiale, copie directe"; cp "$candidate" "$ENV_FILE"; chmod 600 "$ENV_FILE"; cmd_backup; return; }
    merged="$(mktemp)"
    cp "$candidate" "$merged"
    local preserved="" cur
    for k in $CRITICAL_KEYS; do
        cur="$(getval "$k" "$ENV_FILE")"
        [ -z "$cur" ] && continue
        if grep -qE "^$k=" "$merged"; then
            sed -i "s|^$k=.*|$k=$cur|" "$merged"
        else
            echo "$k=$cur" >> "$merged"
        fi
        preserved+="$k "
    done
    # DATABASE_URL embeds the postgres password — realign it on the preserved one
    local pgpw
    pgpw="$(getval POSTGRES_PASSWORD "$merged")"
    if [ -n "$pgpw" ] && grep -qE '^EKYC_DATABASE_URL=' "$merged"; then
        sed -i -E "s|^(EKYC_DATABASE_URL=postgresql(\+\w+)?://[^:/]+:)[^@]*(@)|\1${pgpw}\3|" "$merged"
    fi
    cp -a "$ENV_FILE" "$STATE_DIR/.env.pre-merge.$(date +%Y%m%d-%H%M%S).bak" 2>/dev/null || mkdir -p "$STATE_DIR" && cp -a "$ENV_FILE" "$STATE_DIR/.env.pre-merge.$(date +%Y%m%d-%H%M%S).bak"
    cp "$merged" "$ENV_FILE" && rm -f "$merged"
    chmod 600 "$ENV_FILE"
    echo "merge: .env installe — secrets critiques preserves: ${preserved:-aucun}"
    cmd_check
}

cmd_check() {
    local rc=0
    [ -f "$ENV_FILE" ] || { echo "ECHEC: $ENV_FILE absent" >&2; exit 1; }

    if [ -f "$FINGERPRINTS" ]; then
        if ! diff -q <(fingerprint "$ENV_FILE") "$FINGERPRINTS" >/dev/null 2>&1; then
            echo "ALERTE: un secret critique differe de l'etat de reference:"
            diff <(fingerprint "$ENV_FILE") "$FINGERPRINTS" 2>/dev/null | head -8 | sed 's/^/  /' || true
            echo "  → si rotation intentionnelle: re-enroler les dependances puis 'guard-env.sh backup'"
            echo "  → sinon restaurer: cp $STATE_DIR/.env.<date>.bak $ENV_FILE"
            rc=1
        fi
    else
        echo "info: pas d'etat de reference — lancez 'guard-env.sh backup' apres verification"
    fi

    # jwt canary: catches drift even if fingerprints were re-blessed by mistake
    if [ -f "$CANARY" ]; then
        local jwt; jwt="$(getval EKYC_JWT_SECRET "$ENV_FILE")"
        if [ -n "$jwt" ] && [ "$(jwt_canary "$jwt")" != "$(cat "$CANARY")" ]; then
            echo "ALERTE: EKYC_JWT_SECRET a change — les hash des secrets clients en base sont invalides"
            rc=1
        fi
    fi

    # DATABASE_URL password must match POSTGRES_PASSWORD
    local pgpw dburl
    pgpw="$(getval POSTGRES_PASSWORD "$ENV_FILE")"
    dburl="$(getval EKYC_DATABASE_URL "$ENV_FILE")"
    if [ -n "$pgpw" ] && [ -n "$dburl" ]; then
        local urlpw
        urlpw="$(printf '%s' "$dburl" | sed -E 's|postgresql(\+\w+)?://[^:/]+:([^@]*)@.*|\2|')"
        if [ "$urlpw" != "$pgpw" ]; then
            echo "ALERTE: le mot de passe dans EKYC_DATABASE_URL differe de POSTGRES_PASSWORD"
            rc=1
        fi
        # live probe: the volume keeps the password of first init — test real auth
        if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^ekyc-postgres-1$'; then
            if ! docker exec -e PGPASSWORD="$pgpw" ekyc-postgres-1 psql -U ekyc -d ekyc -t -c "select 1" >/dev/null 2>&1; then
                echo "ALERTE: authentification postgres impossible avec POSTGRES_PASSWORD du .env"
                echo "  → le volume conserve l'ancien mot de passe; resynchroniser: ALTER USER ekyc PASSWORD '...'"
                rc=1
            fi
        fi
    fi

    [ "$rc" = 0 ] && echo "check: coherence OK ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
    return "$rc"
}

case "${1:-}" in
    backup) cmd_backup ;;
    merge)  [ $# -ge 2 ] || { echo "usage: guard-env.sh merge <candidate.env>" >&2; exit 2; }; cmd_merge "$2" ;;
    check)  cmd_check ;;
    *) echo "usage: guard-env.sh {backup|merge <candidate>|check}" >&2; exit 2 ;;
esac
