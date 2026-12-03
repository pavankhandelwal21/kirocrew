"""The self-kill floor does not read ``$KIROCREW_SCRATCH`` as the product's name.

Stopping the session's own background jobs by a path under its scratch folder is
not a kill of the gateway, while every spelling that does name the product, or that
can rebind the variable to it, stays refused.
"""

from __future__ import annotations

import pytest

from kiro_crew.security import is_denied
from kiro_crew.security.self_kill_scratch_var import mask_scratch_var_reads

ALLOWED = [
    'kill $(pgrep -f "$KIROCREW_SCRATCH/picks33/kit/cut.sh")',
    'kill $(pgrep -f "${KIROCREW_SCRATCH}/picks33/kit/cut.sh")',
    "kill $(pgrep -f $KIROCREW_SCRATCH/picks33/kit/cut.sh)",
    'pkill -f "$KIROCREW_SCRATCH/picks33/kit/cut.sh"',
    "pkill -f ${KIROCREW_SCRATCH}/x",
    'killall -r "$KIROCREW_SCRATCH/x"',
    'P=$(pgrep -f "$KIROCREW_SCRATCH/x"); kill $P',
    'pgrep -f "$KIROCREW_SCRATCH/x" | xargs kill',
    "bash -c 'pkill -f \"$KIROCREW_SCRATCH/x\"'",
    'for p in $(pgrep -f "$KIROCREW_SCRATCH/x"); do kill $p; done',
]

DENIED = [
    # The product named literally, in every form the floor already refused.
    "kill $(pgrep -f kirocrew)",
    'kill $(pgrep -f "kirocrew")',
    "kill `pgrep -f kirocrew`",
    "pkill kirocrew",
    "pkill -f kirocrew",
    "pkill -f /usr/local/bin/kirocrew",
    "pkill -f 'x|kirocrew'",
    "killall kirocrew",
    "killall kiro-crew",
    "pgrep -f kirocrew | xargs kill",
    "P=$(pgrep -f kirocrew); kill $P",
    # The scratch variable beside a real target.
    'pkill -f "$KIROCREW_SCRATCH" ; pkill kirocrew',
    'pkill -f "$KIROCREW_SCRATCH/x" && pkill -f kirocrew',
    'pkill -f "$KIROCREW_SCRATCH|kirocrew"',
    'pkill -f "$KIROCREW_SCRATCH/kirocrew"',
    'kill $(pgrep -f "$KIROCREW_SCRATCH/x" ; pgrep -f kirocrew)',
    # Other KIROCREW_* variables can name the product.
    'pkill -f "$KIROCREW_HOME"',
    'kill $(pgrep -f "$KIROCREW_HOME")',
    'pkill -f "$KIROCREW_BIN"',
    # Different variable, different case, or a computed name.
    'pkill -f "$KIROCREW_SCRATCH_X"',
    'pkill -f "$KIROCREW_SCRATCHkirocrew"',
    'pkill -f "$kirocrew_scratch/x"',
    'pkill -f "KIROCREW_SCRATCH"',
    # The command rebinds the variable, so its value is not the scratch folder.
    'KIROCREW_SCRATCH=kirocrew pkill -f "$KIROCREW_SCRATCH"',
    'export KIROCREW_SCRATCH=kirocrew; pkill -f "$KIROCREW_SCRATCH"',
    'KIROCREW_SCRATCH=kiro; pkill -f "${KIROCREW_SCRATCH}crew"',
    'pkill -f "${KIROCREW_SCRATCH:=kirocrew}"',
    'read KIROCREW_SCRATCH <<< kirocrew; pkill -f "$KIROCREW_SCRATCH"',
    'declare "KIROCREW_SCRATCH"=kirocrew; pkill -f "$KIROCREW_SCRATCH"',
    "bash -c 'KIROCREW_SCRATCH=kirocrew; pkill -f $KIROCREW_SCRATCH'",
]


@pytest.mark.parametrize("command", ALLOWED)
def test_scratch_variable_path_kill_is_allowed(command: str) -> None:
    assert is_denied(command) is None


@pytest.mark.parametrize("command", DENIED)
def test_real_self_kill_stays_refused(command: str) -> None:
    assert is_denied(command) is not None


def test_mask_keeps_width_and_needs_the_submitted_case() -> None:
    raw = 'pkill -f "${KIROCREW_SCRATCH}/x" "$KIROCREW_SCRATCH"'
    lower, masked = mask_scratch_var_reads(raw.lower(), raw)
    assert masked is not None and len(masked) == len(raw) and lower == masked.lower()
    assert "kirocrew" not in lower
    # Without the submitted text the case is unknown, so nothing is masked.
    assert mask_scratch_var_reads(raw.lower(), None) == (raw.lower(), None)
