#!/usr/bin/env bash
#
# Runs a command, and stops it and everything it started if it runs too long.
#
# Usage: deadline.sh <seconds> <command> [args...]
#
# The command runs in its own process group. When the deadline passes, the group gets SIGTERM,
# then SIGKILL 5 seconds later, so no child (oras, cosign) outlives it to hold the step's output
# open or publish after the step gave up. Exits with the command's status, 128+n if it was killed
# by signal n, or 124 if the deadline passed. perl is used because coreutils timeout, which only
# signals the command itself, is not on every runner.

set -euo pipefail

[ $# -ge 2 ] || { echo "usage: deadline.sh <seconds> <command> [args...]" >&2; exit 2; }

exec perl -e '
  use POSIX ();
  my $seconds = shift;
  my $pid = fork // die "deadline: fork: $!\n";
  if ($pid == 0) {
    setpgrp(0, 0);
    exec @ARGV or die "deadline: exec $ARGV[0]: $!\n";
  }
  setpgrp($pid, $pid); # also from here, so the group exists whichever process runs first
  $SIG{ALRM} = sub {
    print STDERR "deadline: $ARGV[0] still running after ${seconds}s; stopping it\n";
    kill "TERM", -$pid;
    sleep 5;
    kill "KILL", -$pid;
    waitpid($pid, 0);
    exit 124;
  };
  alarm $seconds;
  waitpid($pid, 0);
  alarm 0;
  exit(POSIX::WIFSIGNALED($?) ? 128 + POSIX::WTERMSIG($?) : POSIX::WEXITSTATUS($?));
' "$@"
