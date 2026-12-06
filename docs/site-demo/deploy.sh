#!/bin/sh
# Stand-in deploy script for the site demo. It echoes the token by mistake so the recording shows redaction.
echo "Building release 1.4.2"
echo "Uploading 12 files to staging"
echo "debug: Authorization: Bearer $DEMO_TOKEN"
echo "Deployed release 1.4.2 to staging"
