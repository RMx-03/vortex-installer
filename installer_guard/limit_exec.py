"""Trusted fixture launcher. Applies limits before exec without a threaded preexec hook."""
import os
import resource
import sys

if __name__=="__main__":
    if len(sys.argv)<3 or sys.argv[1]!="/usr/bin/bwrap":
        raise SystemExit("E_FIXTURE_LAUNCH")
    for key,pair in (
        (resource.RLIMIT_CPU,(8,9)),(resource.RLIMIT_AS,(268435456,268435456)),
        (resource.RLIMIT_NPROC,(128,128)),(resource.RLIMIT_NOFILE,(64,64)),
        (resource.RLIMIT_FSIZE,(524288,524288)),(resource.RLIMIT_CORE,(0,0))):
        resource.setrlimit(key,pair)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    os.execv("/usr/bin/bwrap",sys.argv[1:])
