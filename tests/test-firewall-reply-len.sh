#!/bin/sh
# REPLY_MAX_LEN must limit reply packets sent to NFQUEUE.
# iptables is mocked; no root or network needed.
set -eu
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CONFFILE="$work/config"
: > "$CONFFILE"
. "$repo/etc/init.d/common"

ISP_INTERFACE=eth0
POLICY_MARK=
POLICY_EXCLUDE=0
NFQUEUE_NUM=300
TCP_PORTS=80,443
UDP_PORTS=443

# -N and -C always fail, as on a first start. When NO_LENGTH=1 any rule with
# "-m length" fails, emulating a build without xt_length.
mock_iptables() {
  printf '%s\n' "$*" >> "$work/commands"
  case " $* " in
    *' -N '*|*' -C '*) return 1 ;;
  esac
  if [ "${NO_LENGTH:-0}" = 1 ]; then
    case " $* " in
      *' -m length '*) return 1 ;;
    esac
  fi
  return 0
}
iptables() { mock_iptables "$@"; }
ip6tables() { mock_iptables "$@"; }

reset_commands() {
  : > "$work/commands"
}

fail() {
  echo "$1" >&2
  exit 1
}

check_start() {
  cmd=${1:-iptables}
  reset_commands
  _firewall_start "$cmd" || fail "$cmd start failed"
}

# Rules matching the reply direction for the given source port list.
reply_rules() {
  grep -F -- "-i $ISP_INTERFACE" "$work/commands" | grep -F -- "--sports $1"
}

# Default: the experimental limit is off, replies are queued without a length
# match and upload rules are not limited either.
unset REPLY_MAX_LEN
check_start
reply_rules 443 | grep -Fq -- '-j NFQUEUE' || fail 'UDP reply rule is missing'
reply_rules 80,443 | grep -Fq -- '-j NFQUEUE' || fail 'TCP reply rule is missing'
if grep -Fq -- '-m length' "$work/commands"; then
  fail 'default config still adds the length match'
fi

# A custom limit is used verbatim.
REPLY_MAX_LEN=9000
check_start
reply_rules 443 | grep -Fq -- '--length 0:9000' || fail 'custom limit was not applied'

# Invalid values disable the limit instead of failing.
REPLY_MAX_LEN=not-a-number
check_start
if grep -Fq -- '-m length' "$work/commands"; then
  fail 'invalid limit did not fall back to disabled'
fi
reply_rules 443 | grep -Fq -- '-j NFQUEUE' || fail 'UDP reply rule is missing after invalid limit'

# Zero disables the limit completely, including the capability probe.
REPLY_MAX_LEN=0
check_start
if grep -Fq -- '-m length' "$work/commands"; then
  fail 'REPLY_MAX_LEN=0 still adds the length match'
fi
reply_rules 443 | grep -Fq -- '-j NFQUEUE' || fail 'UDP reply rule is missing'

# IPv6 replies are limited as well.
REPLY_MAX_LEN=1600
IPV6_ENABLED=1
check_start ip6tables
reply_rules 443 | grep -Fq -- '--length 0:1600' || fail 'IPv6 reply rule has no length limit'

# Without xt_length the firewall still starts, only the limit is skipped.
NO_LENGTH=1
REPLY_MAX_LEN=1600
reset_commands
_firewall_start iptables 2>/dev/null || fail 'start failed without xt_length'
if reply_rules 443 | grep -Fq -- '--length'; then
  fail 'reply rules use xt_length even though it is unavailable'
fi
reply_rules 443 | grep -Fq -- '-j NFQUEUE' || fail 'UDP reply rule was lost without xt_length'

printf '%s\n' 'Firewall reply length checks passed'
