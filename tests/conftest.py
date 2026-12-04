import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from lab import RUN, Lab  # noqa: E402


def pytest_addoption(parser):
    parser.addoption("--l2swd", default=os.environ.get("L2SWD", "build/l2swd"))
    parser.addoption("--agentx", default=os.environ.get("L2SW_AGENTX", "build/l2sw-agentx"))


@pytest.fixture(scope="session")
def l2swd(request):
    path = os.path.abspath(request.config.getoption("--l2swd"))
    assert os.access(path, os.X_OK), f"{path} not built"
    if not os.path.isdir(RUN) or os.geteuid() != 0:
        pytest.exit("run inside scripts/run.sh (needs the private namespaces)")
    return path


@pytest.fixture(scope="session")
def agentx(request):
    return os.path.abspath(request.config.getoption("--agentx"))


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" and rep.failed and "lab" in item.funcargs:
        lab = item.funcargs["lab"]
        for name in lab.procs:
            print(f"----- {name}.log\n" + lab.log(name)[-3000:])


@pytest.fixture
def lab(l2swd):
    lab = Lab(l2swd)
    yield lab
    lab.stop()
