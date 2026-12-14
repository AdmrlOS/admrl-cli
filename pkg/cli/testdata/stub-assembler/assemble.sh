#!/bin/sh
# Stub of the assembler (`admrl-assemble assemble`) for TestBuildRealEngine,
# mounted into the locally built tools image: reports what the container
# sees instead of assembling anything.
[ "$1" = assemble ] && [ "$2" = --spec ] || { echo '{"stage":"error","code":"spec","message":"usage"}' >&2; exit 2; }
spec=$3
out=$(sed -n 's/.*"output": *"\([^"]*\)".*/\1/p' "$spec")
auth=$(cat | sed -n 's/.*"auths":{"\([^"]*\)".*/\1/p')
echo '{"stage":"verify","percent":100,"message":"stub"}' >&2
echo '{"stage":"pull","percent":100,"message":"stub pull"}' >&2
root=rw
touch /probe 2>/dev/null || root=ro
capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)
in=$(ls /in | tr '\n' ' ' | sed 's/ $//')
dd if=/dev/zero of=/tmp/scratch bs=1M count=8 2>/dev/null || { echo '{"stage":"error","code":"assemble","message":"tmpfs"}' >&2; exit 1; }
printf 'uid=%s capeff=%s root=%s auth=%s in=%s\n' "$(id -u)" "$capeff" "$root" "$auth" "$in" > "/tmp/$out"
cp "/tmp/$out" "/out/.$out.tmp" && mv "/out/.$out.tmp" "/out/$out" || { echo '{"stage":"error","code":"output","message":"write"}' >&2; exit 1; }
echo "{\"stage\":\"done\",\"percent\":100,\"output\":\"$out\"}" >&2
