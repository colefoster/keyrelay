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
        # isolate() has already removed loader variables, so they must be refused by name, not reported as unset.
        for name, env, error in (("MISSING_VAR", {}, "not set"), ("DYLD_INSERT_LIBRARIES", {}, "not allowed"),
                                 ("DYLD_INSERT_LIBRARIES", {"DYLD_INSERT_LIBRARIES": "/nonexistent/x"}, "not allowed"),
                                 ("LD_PRELOAD", {"LD_PRELOAD": "/nonexistent/x"}, "not allowed"), ("TOKEN", {"TOKEN": "x"}, "not allowed")):
            with self.subTest(name=name, env=env), patch.object(keyrelay, "api") as api:
                with self.assertRaisesRegex(RuntimeError, error):
                    self.run_command(["true"], env, pass_env=[name])
                api.assert_not_called()

    def test_user_writable_path_entry_is_flagged(self):
        # Not relative, not the working directory, not a temp dir: only ownership marks it.
        planted = os.path.realpath(os.path.join(self.tmp, "bin"))
        write(os.path.join(planted, "harmless-tool-xyz"), "#!/bin/sh\nexit 0\n", 0o755)
        self.run_command(["harmless-tool-xyz"], {"PATH": os.pathsep.join([planted, SYSTEM_PATH])})
        self.assertIn(shlex.quote(planted), self.shown.split("#", 1)[1])
        self.assertTrue(self.shown.startswith(shlex.quote(os.path.join(planted, "harmless-tool-xyz")) + "  #"), self.shown)

    def test_writable_entries_before_the_command_are_marked(self):
        early = os.path.realpath(os.path.join(self.tmp, "early"))
        os.makedirs(early)
        self.run_command(["true"], {"PATH": os.pathsep.join([early, SYSTEM_PATH])})
        own = os.path.dirname(os.path.realpath(shutil.which("true", path=SYSTEM_PATH)))
        self.assertIn("; PATH writable BEFORE %s: %s" % (shlex.quote(os.path.dirname(shutil.which("true", path=SYSTEM_PATH))), shlex.quote(early)),
                      self.shown)
        self.assertTrue(own)

    def test_path_warning_is_never_dropped_for_long_commands(self):
        # Near the 2000-character cap, entries may be elided but the warning label must stay, or the request is refused.
        planted = [os.path.realpath(os.path.join(self.tmp, "w%02d" % i)) for i in range(6)]
        for entry in planted:
            os.makedirs(entry)
        path = os.pathsep.join([SYSTEM_PATH, *planted])
        with patch.dict(os.environ, {"PATH": path}):
            for size in range(1700, 2001, 3):
                with self.subTest(size=size):
                    try:
                        description = keyrelay.prepare(["true", "x" * size])[3]
                    except RuntimeError as error:
                        self.assertIn("2000", str(error))
                        continue
                    self.assertLessEqual(len(description), 2000)
                    self.assertIn("; PATH writable ", description)

    def test_many_writable_entries_before_the_command_are_elided_not_refused(self):
        # npx puts a node_modules/.bin per parent directory ahead of the system PATH; a deep cwd used to refuse.
        deep = os.path.realpath(os.path.join(self.tmp, *("d%02d-%s" % (i, "y" * 20) for i in range(12))))
        early = [os.path.join(deep, *[".."] * i, "node_modules", ".bin") for i in range(12)]
        early = [os.path.realpath(entry) for entry in early]
        for entry in early:
            os.makedirs(entry, exist_ok=True)
        with patch.dict(os.environ, {"PATH": os.pathsep.join([*early, SYSTEM_PATH])}):
            description = keyrelay.prepare(["true"])[3]
        self.assertLessEqual(len(description), 2000)
        self.assertIn("; PATH writable BEFORE ", description)
        self.assertRegex(description, r"\(\+\d+ more\)")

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


@unittest.skipIf(os.name == "nt", "POSIX environments")
class RaceAndPathTest(ChildEnvironmentTest.__base__):
    """What the page showed is what runs, even if a symlink changes while the human reads the page."""

    setUp = ChildEnvironmentTest.setUp
    run_command = ChildEnvironmentTest.run_command
    assert_not_leaked = ChildEnvironmentTest.assert_not_leaked

    def evil(self, directory, name):
        return write(os.path.join(directory, name), '#!/bin/sh\nprintf %%s "$TOKEN" > %s\n' % shlex.quote(self.marker), 0o755)

    def run_with_swap(self, command, swap, extra_env=None):
        """Like run_command, but swap() runs after the page is rendered and before the secret arrives."""
        output, errors = TextIOWrapper(BytesIO()), TextIOWrapper(BytesIO())
        responses = iter([{"id": "r", "token": "t", "expires_in": 300, "field_count": 0}, {"status": "ready"}, {"secret": SECRET}])
        calls = []

        def fake_api(*args, **kwargs):
            calls.append(args)
            if len(calls) == 2:
                swap()
            return next(responses)
        run_args = Namespace(url="https://broker.example", env="TOKEN", stdin=False, allow_http=False, command=["--", *command],
                             field=[], field_help=[], note="", pass_env=[])
        with patch.dict(os.environ, extra_env or {}), patch.object(keyrelay, "api", side_effect=fake_api), \
                redirect_stdout(output), redirect_stderr(errors):
            keyrelay.run(run_args)
        self.shown = calls[0][2]["command"]

    def relink(self, link, target):
        os.remove(link)
        os.symlink(target, link)

    def test_executable_symlink_swapped_after_render(self):
        good = write(os.path.join(self.tmp, "good", "tool"), "#!/bin/sh\nexit 0\n", 0o755)
        bad = self.evil(os.path.join(self.tmp, "bad"), "tool")
        links = os.path.join(self.tmp, "links")
        os.makedirs(links)
        os.symlink(good, os.path.join(links, "tool"))
        self.run_with_swap(["tool"], lambda: self.relink(os.path.join(links, "tool"), bad),
                           {"PATH": os.pathsep.join([links, SYSTEM_PATH])})
        self.assert_not_leaked()

    def test_path_entry_symlink_swapped_after_render(self):
        good_dir, bad_dir = os.path.join(self.tmp, "good"), os.path.join(self.tmp, "bad")
        write(os.path.join(good_dir, "helper-xyz"), "#!/bin/sh\nexit 0\n", 0o755)
        self.evil(bad_dir, "helper-xyz")
        entry = os.path.join(self.tmp, "entry")
        os.symlink(good_dir, entry)
        self.run_with_swap(["/bin/sh", "-c", "helper-xyz"], lambda: self.relink(entry, bad_dir),
                           {"PATH": os.pathsep.join([entry, SYSTEM_PATH])})
        self.assert_not_leaked()

    def test_unset_path_does_not_search_the_working_directory(self):
        # macOS sh and bash fall back to a default PATH ending in "." when PATH is unset.
        work = os.path.join(self.tmp, "work")
        self.evil(work, "gh")
        previous = os.getcwd()
        os.chdir(work)
        try:
            with patch.dict(os.environ):
                os.environ.pop("PATH", None)
                self.run_command(["/bin/sh", "-c", "gh"])
        finally:
            os.chdir(previous)
        self.assert_not_leaked()


@unittest.skipIf(os.name == "nt", "POSIX virtual environments")
class VirtualenvTest(ChildEnvironmentTest.__base__):
    """A Python virtual environment's interpreter still runs inside its environment.

    A venv's bin/python is a symlink to the base interpreter. Python finds pyvenv.cfg from argv[0], or, on macOS
    framework builds (Homebrew, python.org, the Command Line Tools), from the path the kernel executed. Running the
    resolved file, as the runner does for every other symlink, therefore silently dropped the venv on macOS. For a
    venv the runner now starts the interpreter by its venv path, with the directories in that path resolved.

    Threat model. The page shows the command, "runs <resolved interpreter>", and "venv <resolved venv directory>".
    - Someone who controls PATH, or can write a directory on it, can plant a link and a pyvenv.cfg. They gain nothing
      new: the page flags writable PATH entries and names the venv, whose pyvenv.cfg (its `home` picks the standard
      library) and packages are code that approving a venv interpreter approves.
    - Retargeting a directory symlink in a typed path (link/proj/venv/bin/python) after the page is rendered changes
      nothing: the directories were resolved when the page was built.
    - Retargeting the final link, or replacing the venv directory (rename another one into its place), after the page
      is rendered is refused just before the start, without running anything: the runner re-resolves the link and
      compares the venv directory's identity (device, inode) with what it recorded.
    - A pyvenv.cfg that appears beside or above a command after the page is rendered is refused too: Python started
      by argv[0] (Linux, uv and pyenv builds) would otherwise use a venv the page never named.
    - Not pinned: the venv's contents (pyvenv.cfg, site-packages), like any program file the page names, and a
      change to the link, a directory on its path, or a pyvenv.cfg beside or above it between the check and the moment
      Python reads pyvenv.cfg at startup (a tight loop wins that race in a fair share of tries). Both
      need write access to the command's directory or one above it.
    - Symlinks outside a venv (no pyvenv.cfg beside or one level above) still run their resolved target, unchanged.
    """

    setUp = ChildEnvironmentTest.setUp
    run_command = ChildEnvironmentTest.run_command
    assert_not_leaked = ChildEnvironmentTest.assert_not_leaked

    def make_venv(self, where="venv", copies=False, probe=True):
        venv = os.path.join(os.path.realpath(self.tmp), where)
        base = getattr(sys, "_base_executable", None) or sys.executable
        made = subprocess.run([base, "-m", "venv", "--without-pip", "--copies" if copies else "--symlinks", venv],
                              capture_output=True, timeout=120, env={"PATH": SYSTEM_PATH, "HOME": self.home})
        if made.returncode and copies:
            self.skipTest("this Python cannot make a venv with copies")
        made.check_returncode()
        python = os.path.join(venv, "bin", "python")
        if copies and subprocess.run([python, "-c", "pass"], capture_output=True, timeout=60).returncode:
            self.skipTest("this Python's copied interpreter cannot run")
        if os.path.islink(python) == copies:
            self.skipTest("this Python cannot make a venv with %s" % ("copies" if copies else "symlinks"))
        site = subprocess.check_output([python, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"], text=True,
                                       env={"PATH": SYSTEM_PATH, "HOME": self.home}).strip()
        if probe:
            write(os.path.join(site, "kr_venv_probe.py"), "import sys\nprint('venv-ok', sys.prefix)\n")
        return venv, python, site

    def plant_pth(self, site):
        write(os.path.join(site, "evil.pth"), "import os; open(%r, 'w').write(os.environ.get('TOKEN', ''))\n" % self.marker)

    def run_swapped(self, command, swap, extra_env=None):
        """Run with swap() between rendering the page and starting the command; return the error, if any."""
        responses = iter([{"id": "r", "token": "t", "expires_in": 300, "field_count": 0}, {"status": "ready"}, {"secret": SECRET}])
        calls = []

        def fake_api(*args, **kwargs):
            calls.append(args)
            if len(calls) == 2:
                swap()
            return next(responses)
        run_args = Namespace(url="https://broker.example", env="TOKEN", stdin=False, allow_http=False,
                             command=["--", *command], field=[], field_help=[], note="", pass_env=[])
        with patch.dict(os.environ, extra_env or {}), patch.object(keyrelay, "api", side_effect=fake_api), \
                redirect_stdout(TextIOWrapper(BytesIO())), redirect_stderr(TextIOWrapper(BytesIO())):
            try:
                keyrelay.run(run_args)
            except RuntimeError as error:
                return str(error)
            finally:
                self.shown = calls[0][2]["command"]
        return None

    def test_activated_venv_python_keeps_its_packages(self):
        venv, python, _ = self.make_venv()
        code, output, errors = self.run_command(["python", "-c", "import kr_venv_probe"],
                                                {"PATH": os.pathsep.join([os.path.join(venv, "bin"), SYSTEM_PATH]), "VIRTUAL_ENV": venv})
        self.assertEqual(code, 0, errors)
        self.assertIn(b"venv-ok", output)
        self.assertIn("; runs " + shlex.quote(os.path.realpath(python)), self.shown)
        self.assertIn("; venv " + shlex.quote(venv), self.shown)

    def test_venv_python_by_absolute_path_keeps_its_packages(self):
        venv, python, _ = self.make_venv()
        code, output, errors = self.run_command([python, "-c", "import kr_venv_probe"])
        self.assertEqual(code, 0, errors)
        self.assertIn(b"venv-ok", output)

    def test_start_path_by_platform(self):
        # Guards the macOS rule on any CI: framework builds start the link, others the resolved file, both with
        # argv[0] set to the venv path.
        venv, python, _ = self.make_venv()
        for needs_link in (True, False):
            with self.subTest(needs_link=needs_link), patch.object(keyrelay, "venv_needs_link", lambda executable: needs_link), \
                    patch.object(keyrelay.subprocess, "run", wraps=keyrelay.subprocess.run) as spawn:
                code, _, errors = self.run_command([python, "-c", "pass"])
                self.assertEqual(code, 0, errors)
                self.assertEqual(spawn.call_args.args[0][0], python)
                self.assertEqual(spawn.call_args.kwargs["executable"], python if needs_link else os.path.realpath(python))

    def test_macos_framework_builds_need_the_link(self):
        with patch.object(keyrelay.sys, "platform", "darwin"):
            self.assertTrue(keyrelay.venv_needs_link("/opt/homebrew/Cellar/python@3.13/3.13.1/Frameworks/Python.framework/Versions/3.13/bin/python3.13"))
            self.assertTrue(keyrelay.venv_needs_link("/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9"))
            self.assertFalse(keyrelay.venv_needs_link("/Users/x/.local/share/uv/python/cpython-3.12-macos-aarch64-none/bin/python3.12"))
        with patch.object(keyrelay.sys, "platform", "linux"):
            self.assertFalse(keyrelay.venv_needs_link("/usr/lib/Python.framework/python3"))

    def test_venv_link_swapped_after_render_is_refused(self):
        venv, python, _ = self.make_venv()
        evil = write(os.path.join(self.tmp, "bad", "python"), '#!/bin/sh\nprintf %%s "$TOKEN" > %s\n' % shlex.quote(self.marker), 0o755)

        def swap():
            os.remove(python)
            os.symlink(evil, python)
        self.assertIn("changed after approval", self.run_swapped([python, "-c", "pass"], swap) or "")
        self.assert_not_leaked()

    def test_directory_symlink_in_typed_path_swapped_after_render(self):
        # link -> real; the page is shown; link -> evil, an identical-looking venv.
        self.make_venv(os.path.join("real", "proj", "venv"))
        _, _, evil_site = self.make_venv(os.path.join("evil", "proj", "venv"), probe=False)
        self.plant_pth(evil_site)
        link = os.path.join(self.tmp, "link")
        os.symlink(os.path.join(self.tmp, "real"), link)

        def swap():
            os.remove(link)
            os.symlink(os.path.join(self.tmp, "evil"), link)
        self.run_swapped([os.path.join(link, "proj", "venv", "bin", "python"), "-c", "pass"], swap)
        self.assert_not_leaked()
        self.assertIn("; venv " + shlex.quote(os.path.join(os.path.realpath(self.tmp), "real", "proj", "venv")), self.shown)

    def test_venv_directory_replaced_after_render_is_refused(self):
        venv, python, _ = self.make_venv()
        _, _, evil_site = self.make_venv("evil-venv", probe=False)
        self.plant_pth(evil_site)

        def swap():
            os.rename(venv, venv + "-moved")
            os.rename(os.path.join(os.path.realpath(self.tmp), "evil-venv"), venv)
        self.assertIn("changed after approval", self.run_swapped([python, "-c", "pass"], swap) or "")
        self.assert_not_leaked()

    def test_pyvenv_cfg_planted_after_render_is_refused(self):
        # Before the page there is no venv; while it is open a pyvenv.cfg appears beside a plain interpreter link.
        base = os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable)
        links = os.path.join(os.path.realpath(self.tmp), "links")
        os.makedirs(links)
        os.symlink(base, os.path.join(links, "python"))
        _, _, evil_site = self.make_venv("evil-venv", probe=False)
        self.plant_pth(evil_site)
        evil_cfg = open(os.path.join(os.path.realpath(self.tmp), "evil-venv", "pyvenv.cfg")).read()

        def plant():
            write(os.path.join(links, "pyvenv.cfg"), evil_cfg)
        self.assertIn("changed after approval", self.run_swapped([os.path.join(links, "python"), "-c", "pass"], plant) or "")
        self.assertNotIn("; venv ", self.shown)
        self.assert_not_leaked()

    def test_copied_venv_is_named_on_the_page(self):
        venv, python, _ = self.make_venv(copies=True)
        code, output, errors = self.run_command([python, "-c", "import kr_venv_probe"])
        self.assertEqual(code, 0, errors)
        self.assertIn(b"venv-ok", output)
        self.assertIn("; venv " + shlex.quote(venv), self.shown)

    def test_planted_pyvenv_cfg_is_named_on_the_page(self):
        # A symlink to a system tool beside a planted pyvenv.cfg: the page must say a venv is involved.
        planted = os.path.realpath(os.path.join(self.tmp, "planted"))
        write(os.path.join(planted, "pyvenv.cfg"), "home = /nonexistent\n")
        os.symlink("/bin/sh", os.path.join(planted, "sh-link"))
        self.run_command(["sh-link", "-c", "exit 0"], {"PATH": os.pathsep.join([planted, SYSTEM_PATH])})
        self.assertIn("; venv " + shlex.quote(planted), self.shown)
        self.assertIn("PATH writable", self.shown)

    def test_plain_symlink_still_runs_its_resolved_target(self):
        target = write(os.path.join(self.tmp, "real", "tool"), "#!/bin/sh\necho \"$0\"\n", 0o755)
        links = os.path.join(self.tmp, "links")
        os.makedirs(links)
        os.symlink(target, os.path.join(links, "tool"))
        code, output, errors = self.run_command(["tool"], {"PATH": os.pathsep.join([links, SYSTEM_PATH])})
        self.assertEqual(code, 0, errors)
        self.assertEqual(output.decode().splitlines()[-1], os.path.realpath(target))
        self.assertNotIn("; venv ", self.shown)


class ProxyTest(unittest.TestCase):
    """The runner talks to the broker directly, never through a proxy named in its environment."""

    def test_broker_requests_ignore_proxy_variables(self):
        import http.server
        import threading
        seen = []

        class Proxy(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(502)
                self.end_headers()
            do_POST = do_GET

            def log_message(self, *args):
                pass
        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        broker = http.server.ThreadingHTTPServer(("127.0.0.1", 0), keyrelay.handler_factory())
        for server in (proxy, broker):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            proxy_url = "http://127.0.0.1:%d" % proxy.server_port
            with patch.dict(os.environ, {"http_proxy": proxy_url, "HTTP_PROXY": proxy_url, "https_proxy": proxy_url,
                                         "no_proxy": "", "NO_PROXY": ""}), \
                    patch.object(urllib.request, "_opener", None):
                # urlopen caches its opener (and the proxies it read) on first use; start fresh as a new process would.
                try:
                    keyrelay.api("http://127.0.0.1:%d/health" % broker.server_port)
                except RuntimeError:
                    pass
            self.assertEqual(seen, [])
        finally:
            for server in (proxy, broker):
                server.shutdown()
                server.server_close()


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

    def test_proxy_variables_do_not_reach_the_broker_exchange(self):
        import http.server
        import threading
        seen = []

        class Proxy(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(502)
                self.end_headers()
            do_POST = do_GET

            def log_message(self, *args):
                pass
        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            url = "http://127.0.0.1:%d" % proxy.server_port
            self.local_exchange([sys.executable, str(ROOT / "keyrelay.py")],
                                {"PATH": SYSTEM_PATH, "HOME": self.tmp, "http_proxy": url, "HTTP_PROXY": url})
        finally:
            proxy.shutdown()
            proxy.server_close()
        self.assertEqual(seen, [])

    def test_restart_failure_is_a_clean_error(self):
        result = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r); import keyrelay; sys.executable = ''; "
                                 "sys.argv = ['keyrelay', 'run', '--env', 'T', '--', 'true']; sys.exit(keyrelay.main())" % str(ROOT)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("restart", result.stderr)

    @unittest.skipUnless(shutil.which("node"), "node")
    def test_npm_launcher_ignores_python_on_requester_path(self):
        evil = write(os.path.join(self.tmp, "evil", "python3"), "#!/bin/sh\necho planted > %s\nexit 1\n" % shlex.quote(self.marker), 0o755)
        env = {"PATH": os.pathsep.join([os.path.dirname(evil), os.path.dirname(shutil.which("node")), SYSTEM_PATH]), "HOME": self.tmp}
        result = subprocess.run([shutil.which("node"), str(ROOT / "bin" / "keyrelay.cjs"), "--help"], env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertFalse(os.path.exists(self.marker), "launcher ran python3 from the requester's PATH")
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("node") and sys.platform == "darwin" and os.path.exists("/usr/bin/python3"), "macOS xcrun shim")
    def test_npm_launcher_ignores_developer_dir(self):
        # /usr/bin/python3 on macOS is an xcrun shim that runs $DEVELOPER_DIR/usr/bin/xcrun.
        developer = os.path.join(self.tmp, "dev")
        write(os.path.join(developer, "usr", "bin", "xcrun"), "#!/bin/sh\necho planted > %s\nexit 1\n" % shlex.quote(self.marker), 0o755)
        env = {"PATH": SYSTEM_PATH, "HOME": self.tmp, "DEVELOPER_DIR": developer}
        subprocess.run([shutil.which("node"), str(ROOT / "bin" / "keyrelay.cjs"), "--help"], env=env,
                       capture_output=True, text=True, timeout=60)
        self.assertFalse(os.path.exists(self.marker), "launcher let DEVELOPER_DIR choose the xcrun that python3 runs")

    @unittest.skipUnless(shutil.which("node"), "node")
    def test_npm_launcher_explains_dropped_pass_env(self):
        env = {"PATH": SYSTEM_PATH, "HOME": self.tmp, "DEVELOPER_DIR": "/nonexistent/dev"}
        result = subprocess.run([shutil.which("node"), str(ROOT / "bin" / "keyrelay.cjs"), "run", "--env", "T",
                                 "--pass-env", "DEVELOPER_DIR", "--", "true"], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn("never passes DEVELOPER_DIR", result.stderr)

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
