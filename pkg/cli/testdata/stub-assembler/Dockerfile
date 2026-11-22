# Stub of the shipwright tools image for TestBuildRealEngine (not shipped).
#   docker build -t admrl-build-stub pkg/cli/testdata/stub-assembler
#   ADMRL_BUILD_DOCKER_TEST=admrl-build-stub go test -run TestBuildRealEngine ./pkg/cli
FROM alpine:3.20
COPY assemble.sh /usr/local/bin/assemble.sh
RUN chmod 0755 /usr/local/bin/assemble.sh
ENTRYPOINT ["/usr/local/bin/assemble.sh"]
