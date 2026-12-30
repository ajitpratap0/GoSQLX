"""pygosqlx in forked processes.

The Go runtime inside the shared library does not survive ``fork()``: a call in
a child forked after the library was loaded would hang, so it must raise
instead. Each scenario runs in a fresh interpreter with a timeout, so that a
regression fails rather than hanging the test run.
"""

import os
import subprocess
import sys
import textwrap

import pytest

import pygosqlx
from pygosqlx import core

pytestmark = pytest.mark.skipif(
    not hasattr(os, "fork"), reason="this platform has no fork()"
)


def _has_library():
    try:
        core._get_lib_path()
    except (FileNotFoundError, OSError):
        return False
    return True


requires_lib = pytest.mark.skipif(
    not _has_library(), reason="GoSQLX shared library not found"
)

_PRELUDE = """\
import multiprocessing, os, sys, traceback
import pygosqlx
from pygosqlx import core


def expect_fork_error(call):
    try:
        call()
    except pygosqlx.GoSQLXError as e:
        assert "spawn" in str(e), str(e)
    else:
        raise AssertionError("no error in the forked child")


def in_child(body, fork=os.fork):
    pid = fork()
    if pid == 0:
        status = 1
        try:
            body()
            status = 0
        except BaseException:
            traceback.print_exc()
        finally:
            sys.stderr.flush()
            os._exit(status)
    deadline = time.monotonic() + 20
    while True:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            assert status == 0, "child failed with status %d" % status
            return
        if time.monotonic() > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            raise AssertionError("child hung")
        time.sleep(0.01)


import signal, time
"""


def _run(body):
    env = dict(os.environ)
    package_parent = os.path.dirname(os.path.dirname(pygosqlx.__file__))
    env["PYTHONPATH"] = os.pathsep.join(
        p for p in (package_parent, env.get("PYTHONPATH")) if p
    )
    proc = subprocess.run(
        [sys.executable, "-c", _PRELUDE + textwrap.dedent(body)],
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert proc.returncode == 0, proc.stderr
    return proc


@requires_lib
def test_every_function_raises_in_child_forked_after_use():
    _run(
        """
        calls = [
            lambda: pygosqlx.parse("SELECT 1"),
            lambda: pygosqlx.validate("SELECT 1"),
            lambda: pygosqlx.validate_detailed("SELECT 1"),
            lambda: pygosqlx.validate("SELECT 1", dialect="mysql"),
            lambda: pygosqlx.format("SELECT 1"),
            lambda: pygosqlx.extract_tables("SELECT 1"),
            lambda: pygosqlx.extract_columns("SELECT 1"),
            lambda: pygosqlx.extract_functions("SELECT 1"),
            lambda: pygosqlx.extract_metadata("SELECT 1"),
            lambda: pygosqlx.lint("SELECT 1"),
            lambda: pygosqlx.security_scan("SELECT 1"),
            lambda: pygosqlx.transpile("SELECT 1", "mysql", "postgresql"),
            pygosqlx.dialects,
            pygosqlx.version,
        ]
        assert pygosqlx.validate("SELECT 1")

        def body():
            for call in calls:
                expect_fork_error(call)
            in_child(lambda: expect_fork_error(calls[0]))

        in_child(body)
        assert pygosqlx.validate("SELECT 1")  # the parent is unaffected
        """
    )


@requires_lib
def test_child_forked_before_load_works_and_its_children_raise():
    _run(
        """
        def body():
            assert pygosqlx.validate("SELECT 1")
            in_child(lambda: expect_fork_error(pygosqlx.version))

        in_child(body)
        assert pygosqlx.validate("SELECT 1")
        """
    )


@requires_lib
def test_fork_while_another_thread_holds_the_load_lock():
    _run(
        """
        with core._lib_lock:
            in_child(lambda: pygosqlx.version())
        """
    )


@requires_lib
def test_fork_from_c_without_python_hooks_raises():
    _run(
        """
        import ctypes
        assert pygosqlx.validate("SELECT 1")
        in_child(
            lambda: expect_fork_error(pygosqlx.version),
            fork=ctypes.PyDLL(None).fork,
        )
        """
    )


@requires_lib
def test_result_is_not_freed_in_child_forked_during_a_call():
    # A signal handler or finalizer can fork between a call and its free.
    _run(
        """
        lib = core._get_lib()
        real_free, freed, pids = lib.gosqlx_free, [], []

        def free(ptr):
            freed.append(ptr)
            real_free(ptr)

        def call_then_fork():
            ptr = lib.gosqlx_dialects()
            pids.append(os.fork())
            return ptr

        lib.gosqlx_free = free
        core._call_and_decode(call_then_fork)
        if pids[0] == 0:
            os._exit(1 if freed else 0)
        assert len(freed) == 1
        in_child_status = os.waitpid(pids[0], 0)[1]
        assert in_child_status == 0, "the child called gosqlx_free"
        """
    )


@requires_lib
@pytest.mark.parametrize("method", ["fork", "spawn"])
def test_multiprocessing_pool_after_use_in_parent(method):
    _run(
        f"""
        pygosqlx.validate("SELECT 1")
        with multiprocessing.get_context({method!r}).Pool(2) as pool:
            result = pool.map_async(pygosqlx.validate, ["SELECT 1"] * 4)
            if {method!r} == "spawn":
                assert result.get(60) == [True] * 4
            else:
                expect_fork_error(lambda: result.get(30))
        """
    )
