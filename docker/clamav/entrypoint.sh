#!/bin/sh
set -eu

mkdir -p /var/lib/clamav /run/clamav
chown -R clamav:clamav /var/lib/clamav /run/clamav

# Download official ClamAV definitions if not already cached in the volume.
if [ ! -f /var/lib/clamav/main.cvd ] && [ ! -f /var/lib/clamav/main.cld ]; then
    echo "ClamAV database not cached; running freshclam..."
    if ! su -s /bin/sh clamav -c "freshclam --stdout"; then
        echo "Warning: freshclam failed (offline/rate-limited); installing local EICAR signature fallback."
        # Standard EICAR hex signature in ClamAV .ndb format so local offline dev still detects EICAR.
        echo "Win.Test.EICAR_HDB-1:0:*:58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a" > /var/lib/clamav/eicar_fallback.ndb
        chown clamav:clamav /var/lib/clamav/eicar_fallback.ndb
    fi
fi

echo "Starting clamd on 0.0.0.0:3310..."
exec clamd -c /etc/clamav/clamd.conf
