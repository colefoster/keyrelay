"""Invented commands for the PreToolUse guard and `keyrelay audit`. No real credentials.

ORDINARY (hand-written) and generated_ordinary() (hashes, ids, digests, encoded fixtures) are what developers and
agents run every day; none of it holds a credential, so every match is a false positive. leaky() follows the shapes
Apiiro and GitGuardian reported in saved "don't ask again" rules (2026-11): database passwords on the command line,
sshpass, bearer and API-key headers, connection strings, provider tokens. Secret-shaped values are generated when
the functions run, so the repository holds no complete credential-shaped literal.
"""

import base64
import hashlib
import random
import string
import uuid

RNG = random.Random(1128)


def chars(length, alphabet=string.ascii_letters + string.digits):
    return "".join(RNG.choice(alphabet) for _ in range(length))


def hexed(length):
    return chars(length, "0123456789abcdef")


def password():
    # Mixed letters, digits, and a symbol, like a person-chosen or generated database password.
    return chars(4, string.ascii_uppercase) + chars(6, string.ascii_lowercase) + chars(3, string.digits) + "!"


ORDINARY = [
    "git status", "git diff --stat HEAD~3", "git log --oneline -20", "git log --format=%H -n 5",
    "git push origin main", "git commit -m 'Fix token refresh when the session expires'",
    "git checkout -b fix/password-reset", "git rebase -i HEAD~4", "git stash pop",
    "npm install", "npm run test -- --watch=false", "npm run build", "npx tsc --noEmit", "pnpm add -D vitest",
    "yarn workspace api test", "pip install -r requirements.txt", "pip install --user httpx",
    "python3 -m pytest tests/test_auth.py -k token", "uv run pytest -q", "cargo test --release", "go test ./...",
    "make lint", "ls -la ~/.ssh", "cat package.json", "grep -rn 'API_KEY' src/", "rg --files-with-matches password",
    "mkdir -p build/out", "rm -rf dist", "cp .env.example .env", "chmod 600 ~/.ssh/id_ed25519",
    "ssh -p 2222 deploy@build.example.com", "ssh -i ~/.ssh/deploy_key ubuntu@10.0.0.5", "scp -P 2222 out.tar.gz host:/tmp",
    "docker run -p 8080:80 -u 1000:1000 nginx:1.27", "docker run --rm -u www-data:www-data php:8.3-cli php -v",
    "docker compose up -d db", "docker login --username ci --password-stdin < token.txt",
    "kubectl get secret app-tls -o yaml", "kubectl create secret generic db --from-env-file=.env",
    "aws s3 ls s3://build-artifacts", "aws sts get-caller-identity --profile dev",
    "gh auth login --with-token < ~/.config/gh-token", "op read op://Private/GitHub/token",
    "export GITHUB_TOKEN=$(op read op://Private/GitHub/token)", "export API_KEY=\"$SERVICE_API_KEY\"",
    "PGPASSWORD=$PGPASSWORD psql -h db.example.com -U app", "PGPASSWORD=\"${DB_PASS}\" pg_dump app > dump.sql",
    "psql postgres://localhost:5432/app", "psql \"$DATABASE_URL\" -c 'select 1'",
    "mysql -u root -p", "mysql -h 127.0.0.1 -P 3306 -u app -p app_db", "mysql -u app -p$MYSQL_PASSWORD app",
    "redis-cli -h cache -p 6379 ping", "redis-cli -a \"$REDIS_PASSWORD\" info",
    "curl -s https://api.example.com/v1/items?page=2", "curl -H 'Accept: application/json' https://api.example.com",
    "curl -H \"Authorization: Bearer $TOKEN\" https://api.example.com/me",
    "curl -H 'Authorization: Bearer ${API_TOKEN}' https://api.example.com/me",
    "curl -u \"$USER:$TOKEN\" https://registry.example.com/v2/", "curl -u admin https://jenkins.example.com/api/json",
    "curl -X POST -d @payload.json https://hooks.example.com/build",
    "curl -H 'X-Request-Id: 1f7c2b' https://api.example.com/health",
    "wget https://example.com/archive.tar.gz", "sshpass -f ~/.pw ssh admin@nas.local uptime",
    "terraform plan -var-file=prod.tfvars", "terraform apply -auto-approve",
    "helm upgrade --install app ./chart --set image.tag=v1.4.2",
    "openssl rand -hex 32", "openssl genrsa -out key.pem 2048", "ssh-keygen -t ed25519 -C ci@example.com",
    "base64 -d < fixture.b64 > fixture.bin", "jq '.permissions.allow' .claude/settings.local.json",
    "sed -i '' 's/password=.*/password=REDACTED/' config.ini", "echo 'password: ********' > notes.txt",
    "export TOKEN_COUNT=24000", "export DB_PASSWORD=changeme", "MYSQL_PWD=root mysql -u root",
    "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "python3 manage.py createsuperuser --username admin",
    "node scripts/rotate-keys.js --dry-run", "./bin/deploy --env staging --token-file ~/.deploy-token",
    "./scripts/release.sh --password-stdin", "vault kv get secret/app/db", "doppler run -- npm start",
    "infisical run --env=dev -- npm run dev", "npx keyrelay run --env API_TOKEN -- ./deploy.sh",
    "git clone git@github.com:example/app.git", "git clone https://github.com/example/app.git",
    "git remote add origin ssh://git@git.example.com:2222/team/app.git",
    "npm config get registry", "npm view keyrelay version", "brew install postgresql@16",
    "ffmpeg -i in.mov -c:v libx264 -crf 23 out.mp4", "tar -czf backup.tar.gz ./data",
    "find . -name '*.secret' -delete", "env | grep -i proxy", "printenv HOME",
    "curl https://user@example.com/repo.git", "psql -h db -U app -W", "pg_dump -Fc -f out.dump postgres://app@db/app",
    # Pagination tokens, reference schemes, ARNs, ports, user:group pairs, and bare key headers.
    "docker run -u nobody:nogroup alpine id", "docker exec -u root:wheel app sh", "docker run --user=app:staff img",
    "docker build --secret id=aws,src=$HOME/.aws/credentials .", "docker run --name mysql -p3306:3306 mysql:8",
    "docker run -d --name redis -p 6379:6379 redis", "chown -R www-data:www-data /var/www",
    "aws logs get-log-events --starting-token AbCdEf0123456789xyzQ --log-group-name app",
    "aws ec2 run-instances --client-token 550e8400-e29b-41d4-a716-446655440000 --image-id ami-1",
    "gcloud compute instances list --page-token=Qw3rTy9UiOpAsDfGh", "docker run --name mysql -p3306:3306/tcp mysql:8",
    "aws rds modify-db-instance --master-user-password file://pw.txt --db-instance-identifier app",
    "PGPASSWORD=op://Private/db/password op run -- psql -h db.example.com",
    "aws secretsmanager get-secret-value --secret-id arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app/db-a1B2c3",
    "grep -rn -- '-----BEGIN RSA PRIVATE KEY-----' ~/code", "curl --user-agent=Chrome:abcdef https://example.com",
    "gcloud logging read --next-page-token Qw3rTy9UiOpAsDfGh2 --limit 10",
]

FILE_TEXT = [
    "API_KEY=\nDATABASE_URL=postgres://user:password@localhost:5432/app\n",
    "const token = process.env.GITHUB_TOKEN;\n",
    "password = os.environ['DB_PASSWORD']\n",
    "# Set SECRET_KEY in your environment before running\nSECRET_KEY = env('SECRET_KEY')\n",
    "jwt_secret: ${JWT_SECRET}\n",
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
    "expect(maskToken('abc')).toBe('***')\n",
    "Authorization: Bearer <token>\n",
    "curl -H 'X-API-Key: YOUR_API_KEY' https://api.example.com\n",
    "const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, });\n",
    "headers = {'Authorization': 'Bearer ' + config['token']}\n",
    "GITHUB_TOKEN=ghp_" + "x" * 36 + "\nSTRIPE_KEY=sk_live_" + "0" * 24 + "\nAWS_ACCESS_KEY_ID=AKIA" + "X" * 16 + "\n",
]


def generated_ordinary(count=100):
    """Values that look random but are not credentials: hashes, ids, digests, encoded fixtures."""
    rows = []
    for i in range(count):
        sha, uid = hexed(40), str(uuid.UUID(int=RNG.getrandbits(128)))
        digest = hashlib.sha256(str(i).encode()).hexdigest()
        blob = base64.b64encode(bytes(RNG.getrandbits(8) for _ in range(48))).decode()
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(str(i).encode()).digest()).decode()
        rows += [
            "git show " + sha,
            "git cherry-pick %s %s" % (sha[:12], hexed(40)),
            "curl https://api.example.com/v1/orders/" + uid,
            "docker pull ghcr.io/example/app@sha256:" + digest,
            "echo %s | base64 -d > fixture.bin" % blob,
            "echo '%s  dist/app.tgz' | shasum -a 256 -c" % digest,
            "npm cache verify # integrity %s" % integrity,
            "aws s3 cp s3://bucket/%s/build.zip ." % chars(26, string.ascii_uppercase + string.digits),
            "open https://example.com/share/%s" % chars(21, string.ascii_letters + string.digits + "_-"),
            "export REQUEST_ID=%s" % chars(32),
        ]
    return rows


def leaky():
    """(label, command, value) for commands that carry a credential."""
    pw, token = password(), chars(40)
    rows = [
        ("pgpassword", "PGPASSWORD=%s psql -h db.prod.example.com -U app app" % pw, pw),
        ("pgpassword-quoted", "PGPASSWORD='%s' pg_dump -h db.example.com app > app.sql" % pw, pw),
        ("mysql-p", "mysql -h db.example.com -u app -p%s app" % pw, pw),
        ("mysql-password", "mysqldump --password=%s -u app app" % pw, pw),
        ("mysql-pwd", "MYSQL_PWD=%s mysql -u app -h db.example.com" % pw, pw),
        ("sshpass", "sshpass -p '%s' ssh root@203.0.113.7" % pw, pw),
        ("redis-a", "redis-cli -h cache.example.com -a %s info" % pw, pw),
        ("curl-u", "curl -u deploy:%s https://registry.example.com/v2/" % pw, pw),
        ("bearer", "curl -H \"Authorization: Bearer %s\" https://api.example.com/me" % token, token),
        ("api-key-header", "curl -H 'X-API-Key: %s' https://api.example.com/items" % token, token),
        ("n8n-header", "curl -H \"X-N8N-API-KEY: %s\" https://n8n.example.com/api/v1/workflows" % token, token),
        ("postgres-url", "psql postgres://app:%s@db.example.com:5432/app" % pw, pw),
        ("mongodb-url", "mongosh 'mongodb+srv://app:%s@cluster0.example.net/app'" % pw, pw),
        ("git-token-url", "git clone https://x-access-token:%s@github.com/example/app.git" % token, token),
        ("token-flag", "./bin/deploy --token %s --env prod" % token, token),
        ("api-key-flag", "vendor-cli login --api-key=%s" % token, token),
        ("export-token", "export SERVICE_AUTH_TOKEN=%s" % token, token),
        ("quoted-metachar", "PGPASSWORD='%s&%s' psql -h db.example.com" % (pw, pw[:5]), "%s&%s" % (pw, pw[:5])),
        ("quoted-space", "mysql -h db.example.com -u app -p\"%s %s\" app" % (pw, pw[:4]), "%s %s" % (pw, pw[:4])),
        ("sshpass-quoted-symbols", "sshpass -p '%s;|<>' ssh root@203.0.113.7" % pw, pw + ";|<>"),
        ("github", "GH_TOKEN=ghp_%s gh api user" % chars(36), None),
        ("anthropic", "ANTHROPIC_API_KEY=sk-ant-api03-%s claude -p hi" % chars(95), None),
        ("openai", "curl https://api.openai.com/v1/models -H 'Authorization: Bearer sk-proj-%s'" % chars(120), None),
        ("aws", "AWS_ACCESS_KEY_ID=AKIA%s aws s3 ls" % chars(16, string.ascii_uppercase + string.digits), None),
        ("gitlab", "curl --header 'PRIVATE-TOKEN: glpat-%s' https://gitlab.example.com/api/v4/projects" % chars(20), None),
        ("npm", "npm config set //registry.npmjs.org/:_authToken npm_%s" % chars(36), None),
        ("supabase", "supabase login --token sbp_%s" % hexed(40), None),
        ("slack", "curl -H 'Authorization: Bearer xoxb-123456789012-987654321098-%s' https://slack.com/api/auth.test" % chars(24), None),
        ("stripe", "curl https://api.stripe.com/v1/charges -u sk_live_%s:" % chars(24), None),
    ]
    jwt_body = base64.urlsafe_b64encode(b'{"role":"service_role","iss":"supabase"}').decode().rstrip("=")
    rows.append(("supabase-service-jwt", "curl -H 'apikey: eyJhbGciOiJIUzI1NiJ9.%s.%s' https://x.supabase.co/rest/v1/t"
                 % (jwt_body, chars(43, string.ascii_letters + string.digits + "_-")), None))
    return rows


def public_anon_jwt():
    body = base64.urlsafe_b64encode(b'{"role":"anon","iss":"supabase"}').decode().rstrip("=")
    return "eyJhbGciOiJIUzI1NiJ9.%s.%s" % (body, chars(43, string.ascii_letters + string.digits + "_-"))
