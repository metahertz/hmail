# Installed by `hmail init` and run on every message a logged-in user submits
# (webmail/JMAP, SMTP submission, calendar mail sent on their behalf).
#
# Stalwart already limits the envelope sender to the user's own addresses and
# aliases. The From header, which is what recipients see and what the DKIM
# signature vouches for, is not checked. Without this script one user could
# put another user's address there.
require ["variables", "envelope", "reject", "relational", "comparator-i;ascii-numeric"];

if envelope :matches "from" "*" {
    set "sender" "${1}";
}

if not address :count "eq" :comparator "i;ascii-numeric" "from" "1" {
    reject "550 5.7.1 A message must have exactly one From address.";
} elsif not address :is "from" "${sender}" {
    # Calendar reminders are sent by the server in the user's name, to the user,
    # from calendar-notification@<their domain>. Nothing else may differ.
    if not allof(address :is :localpart "from" "calendar-notification",
                 envelope :count "eq" :comparator "i;ascii-numeric" "to" "1",
                 envelope :is "to" "${sender}") {
        reject "550 5.7.1 The From address must be the address you are sending as.";
    }
}
