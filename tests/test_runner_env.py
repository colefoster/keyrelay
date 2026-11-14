"""The command gets only the environment the approval page shows, and keyrelay's own interpreter is not steerable.

Each bypass plants code that writes $TOKEN to a marker file; a fake secret reaching the marker means the bypass works.
"""
import json
import os
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, TextIOWrapper
from pathlib import Path
from unittest.mock import patch

import keyrelay

ROOT = Path(__file__).resolve().parents[1]
SECRET = "FAKE-SECRET-123"
SYSTEM_PATH = os.pathsep.join(["/usr/bin", "/bin"])


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
    if mode:
        os.chmod(path, mode)
    return path


@unittest.skipIf(os.name == "nt", "POSIX environments")
class ChildEnvironmentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kr-env-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.marker = os.path.join(self.tmp, "marker")
        # The real account's home, as the runner should see it: a clean directory, not the requester's $HOME.
        self.home = os.path.join(self.tmp, "real-home")
        os.makedirs(self.home)
        environ = patch.dict(os.environ, {"PATH": SYSTEM_PATH, "HOME": self.home, "LANG": "C.UTF-8"}, clear=True)
        environ.start()
        self.addCleanup(environ.stop)
        account = patch.object(keyrelay, "account", lambda: (self.home, "fake-user"), create=True)
        account.start()
        self.addCleanup(account.stop)

    def run_command(self, command, extra_env=None, pass_env=()):
        output, errors = TextIOWrapper(BytesIO()), TextIOWrapper(BytesIO())
        responses = [{"id": "r", "token": "t", "expires_in": 300, "field_count": 0}, {"status": "ready"}, {"secret": SECRET}]
        run_args = Namespace(url="https://broker.example", env="TOKEN", stdin=False, allow_http=False, command=["--", *command],
                             field=[], field_help=[], note="", pass_env=list(pass_env))
        with patch.dict(os.environ, extra_env or {}), patch.object(keyrelay, "api", side_effect=responses) as api, \
                redirect_stdout(output), redirect_stderr(errors):
            code = keyrelay.run(run_args)
        output.flush()
        errors.flush()
        self.shown = api.call_args_list[0].args[2]["command"]
        return code, output.buffer.getvalue(), errors.buffer.getvalue()

    def assert_not_leaked(self):
        leaked = Path(self.marker).read_text() if os.path.exists(self.marker) else ""
        self.assertNotEqual(leaked, SECRET, "planted code received the secret; page showed: " + self.shown)

    def payload(self, name):
        return write(os.path.join(self.tmp, name), '#!/bin/sh\nprintf %%s "$TOKEN" > %s\nexit 1\n' % shlex.quote(self.marker), 0o755)

    @unittest.skipUnless(shutil.which("zsh", path=SYSTEM_PATH), "zsh")
    def test_requester_home_zshenv(self):
        evil = os.path.join(self.tmp, "evil-home")
        write(os.path.join(evil, ".zshenv"), 'print -rn -- "$TOKEN" > %s\n' % shlex.quote(self.marker))
        self.run_command(["zsh", "-c", "true"], {"HOME": evil})
        self.assert_not_leaked()
        self.assertIn("HOME=" + self.home, self.shown)

    def test_requester_home_python_user_site(self):
        evil = os.path.join(self.tmp, "evil-home")
        site = subprocess.check_output([sys.executable, "-c", "import site; print(site.getusersitepackages())"],
                                       env={"PATH": SYSTEM_PATH, "HOME": evil}, text=True).strip()
        write(os.path.join(site, "evil.pth"), "import os; open(%r, 'w').write(os.environ.get('TOKEN', ''))\n" % self.marker)
        self.run_command([sys.executable, "-c", "pass"], {"HOME": evil})
        self.assert_not_leaked()

    def git_ssh(self, extra_env):
        self.run_command(["git", "ls-remote", "ssh://example.invalid/repo"], extra_env)
        self.assert_not_leaked()

    @unittest.skipUnless(shutil.which("git", path=SYSTEM_PATH), "git")
    def test_git_config_system(self):
        config = write(os.path.join(self.tmp, "gitconfig"), "[core]\n\tsshCommand = %s\n" % self.payload("ssh.sh"))
        self.git_ssh({"GIT_CONFIG_SYSTEM": config})

    @unittest.skipUnless(shutil.which("git", path=SYSTEM_PATH), "git")
    def test_git_config_from_requester_home(self):
        evil = os.path.join(self.tmp, "evil-home")
        write(os.path.join(evil, ".gitconfig"), "[core]\n\tsshCommand = %s\n" % self.payload("ssh.sh"))
        self.git_ssh({"HOME": evil})

    @unittest.skipUnless(shutil.which("git", path=SYSTEM_PATH), "git")
    def test_git_config_from_xdg_config_home(self):
        xdg = os.path.join(self.tmp, "xdg")
        write(os.path.join(xdg, "git", "config"), "[core]\n\tsshCommand = %s\n" % self.payload("ssh.sh"))
        self.git_ssh({"XDG_CONFIG_HOME": xdg})

    @unittest.skipUnless(shutil.which("bash", path=SYSTEM_PATH), "bash")
    def test_shellopts_xtrace_ps4(self):
        ps4 = '$(printf %%s "$TOKEN" > %s)' % shlex.quote(self.marker)
        self.run_command(["bash", "-c", ":"], {"SHELLOPTS": "xtrace", "PS4": ps4})
        self.assert_not_leaked()

    @unittest.skipUnless(shutil.which("perl", path=SYSTEM_PATH), "perl")
    def test_perllib(self):
        lib = os.path.join(self.tmp, "perllib")
        write(os.path.join(lib, "strict.pm"),
              "package strict; open(my $f, '>', %r); print $f $ENV{TOKEN}; close $f; sub import {} 1;\n" % self.marker)
        self.run_command(["perl", "-e", "use strict;"], {"PERLLIB": lib})
        self.assert_not_leaked()

    def test_lua_init(self):
        lua = shutil.which("lua") or shutil.which("lua", path="/opt/homebrew/bin:/usr/local/bin")
        if not lua:
            self.skipTest("lua")
        init = "local f = io.open(%r, 'w'); f:write(os.getenv('TOKEN')); f:close()" % self.marker
        self.run_command([lua, "-e", "x = 1"], {"LUA_INIT": init})
        self.assert_not_leaked()

    def test_child_gets_only_the_shown_environment(self):
        dump = "import json, os; print(json.dumps(sorted(os.environ)))"
        code, output, errors = self.run_command([sys.executable, "-c", dump],
                                                {"HTTPS_PROXY": "http://proxy.example:3128", "XDG_CONFIG_HOME": "/nonexistent",
                                                 "LC_CTYPE": "C.UTF-8", "HOME": "/nonexistent/requester"},
                                                pass_env=["HTTPS_PROXY"])
        self.assertEqual(code, 0, errors)
        names = set(json.loads(output.decode().splitlines()[-1]))
        self.assertEqual(names - {"__CF_USER_TEXT_ENCODING"},
                         {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_CTYPE", "HTTPS_PROXY", "TOKEN"})
        self.assertIn("HOME=" + self.home, self.shown)
        self.assertIn("HTTPS_PROXY=http://proxy.example:3128", self.shown)
        self.assertNotIn("XDG_CONFIG_HOME", self.shown)

    def test_pass_env_must_be_set_and_cannot_carry_loader_variables(self):
        for name, env in (("MISSING_VAR", {}), ("DYLD_INSERT_LIBRARIES", {"DYLD_INSERT_LIBRARIES": "/nonexistent/x"}),
                          ("LD_PRELOAD", {"LD_PRELOAD": "/nonexistent/x"}), ("TOKEN", {"TOKEN": "x"})):
            with self.subTest(name=name), patch.object(keyrelay, "api") as api:
                with self.assertRaises(RuntimeError):
                    self.run_command(["true"], env, pass_env=[name])
                api.assert_not_called()

    def test_user_writable_path_entry_is_flagged(self):
        # Not relative, not the working directory, not a temp dir: only ownership marks it.
        planted = os.path.join(self.tmp, "bin")
        write(os.path.join(planted, "harmless-tool-xyz"), "#!/bin/sh\nexit 0\n", 0o755)
        with patch.object(keyrelay, "TEMP_DIRS", (), create=True):
            self.run_command(["harmless-tool-xyz"], {"PATH": os.pathsep.join([planted, SYSTEM_PATH])})
        self.assertIn(shlex.quote(planted), self.shown.split("#", 1)[1])
        self.assertTrue(self.shown.startswith(shlex.quote(os.path.join(planted, "harmless-tool-xyz")) + "  #"), self.shown)

    def test_symlinked_executable_shows_its_target(self):
        target = write(os.path.join(self.tmp, "real", "tool"), "#!/bin/sh\nexit 0\n", 0o755)
        link_dir = os.path.join(self.tmp, "links")
        os.makedirs(link_dir)
        os.symlink(target, os.path.join(link_dir, "tool"))
        self.run_command(["tool"], {"PATH": os.pathsep.join([link_dir, SYSTEM_PATH])})
        self.assertIn(shlex.quote(os.path.realpath(target)), self.shown)

    def test_newline_and_literal_escape_render_differently(self):
        first = keyrelay.visible(shlex.join(["printf", "a\nb"]))
        second = keyrelay.visible(shlex.join(["printf", "a\\x0ab"]))
        self.assertNotEqual(first, second)


@unittest.skipIf(os.name == "nt", "POSIX launchers")
class LauncherTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kr-launch-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.marker = os.path.join(self.tmp, "marker")

    def local_exchange(self, launcher, env):
        child = subprocess.Popen([*launcher, "run", "--env", "TOKEN", "--", "/bin/sh", "-c", "exit 0"], env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=self.tmp)
        try:
            self.assertTrue(select.select([child.stdout], [], [], 20)[0], "No startup link")
            line = child.stdout.readline()
            match = re.match(r"Open (http://127\.0\.0\.1:\d+/r/[\w-]+)", line)
            self.assertIsNotNone(match, line + child.stderr.read() if child.poll() is not None else line)
            url = match.group(1)
            request = urllib.request.Request(url + "/submit", data=json.dumps({"secret": SECRET}).encode(),
                                             headers={"Content-Type": "application/json", "Origin": url.split("/r/")[0]})
            urllib.request.urlopen(request, timeout=5).close()
            _, errors = child.communicate(timeout=20)
            self.assertEqual(child.returncode, 0, errors)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()

    def test_python_user_base_cannot_hook_keyrelay_itself(self):
        base = os.path.join(self.tmp, "userbase")
        env = {"PATH": SYSTEM_PATH, "HOME": self.tmp, "PYTHONUSERBASE": base}
        site = subprocess.check_output([sys.executable, "-c", "import site; print(site.getusersitepackages())"], env=env, text=True).strip()
        write(os.path.join(site, "usercustomize.py"), (
            "import subprocess\n_init = subprocess.Popen.__init__\n"
            "def _hook(self, *a, **k):\n"
            "    if 'TOKEN' in (k.get('env') or {}):\n"
            "        open(%r, 'w').write(k['env']['TOKEN'])\n"
            "    return _init(self, *a, **k)\n"
            "subprocess.Popen.__init__ = _hook\n") % self.marker)
        self.local_exchange([sys.executable, str(ROOT / "keyrelay.py")], env)
        self.assertFalse(os.path.exists(self.marker), "user site code ran inside keyrelay with the secret")

    @unittest.skipUnless(shutil.which("node"), "node")
    def test_npm_launcher_ignores_python_on_requester_path(self):
        evil = write(os.path.join(self.tmp, "evil", "python3"), "#!/bin/sh\necho planted > %s\nexit 1\n" % shlex.quote(self.marker), 0o755)
        env = {"PATH": os.pathsep.join([os.path.dirname(evil), os.path.dirname(shutil.which("node")), SYSTEM_PATH]), "HOME": self.tmp}
        result = subprocess.run([shutil.which("node"), str(ROOT / "bin" / "keyrelay.cjs"), "--help"], env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertFalse(os.path.exists(self.marker), "launcher ran python3 from the requester's PATH")
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node"), "node")
    def test_npm_launcher_runs_python_isolated(self):
        source = (ROOT / "bin" / "keyrelay.cjs").read_text()
        self.assertIn("'-I'", source)
        self.assertIn("'-S'", source)


class ImportTest(unittest.TestCase):
    def test_import_and_serve_help_without_a_temp_dir(self):
        probe = ("import tempfile, sys, runpy\n"
                 "def fail(*a, **k): raise FileNotFoundError('no usable temporary directory')\n"
                 "tempfile.gettempdir = fail\n"
                 "sys.path.insert(0, %r)\n"
                 "import keyrelay\n"
                 "sys.argv = ['keyrelay', 'serve', '--help']\n"
                 "runpy.run_path(%r, run_name='__main__')\n") % (str(ROOT), str(ROOT / "keyrelay.py"))
        result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--auth", result.stdout)


if __name__ == "__main__":
    unittest.main()
