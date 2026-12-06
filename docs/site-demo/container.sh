#!/bin/sh
# Runs inside python:3.12-slim as root: a throwaway "dev" account and ~/project, so no real paths appear.
set -e
useradd -m -s /bin/sh dev
mkdir /home/dev/project
cp /demo/deploy.sh /home/dev/project/deploy.sh
chmod 755 /home/dev/project/deploy.sh
chown -R dev:dev /home/dev/project
printf '#!/bin/sh\nexec python3 /opt/keyrelay/keyrelay.py "$@"\n' > /usr/local/bin/keyrelay
chmod 755 /usr/local/bin/keyrelay
set +e
su dev -c 'cd ~/project && keyrelay run --env DEMO_TOKEN -- ./deploy.sh' > /out/run.txt 2>&1
echo "exit $?" >> /out/run.txt
