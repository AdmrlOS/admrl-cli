// Package assembler is the standalone media assembler `admrl build` and
// `admrl board check` run on the customer's machine (the api/standalone
// contract): the CLI builds it as a static Linux binary whose main is
// os.Exit(assembler.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)), and
// runs it either directly (a Linux host that passes `preflight`) or in a
// container built locally from public packages:
//
//	docker run --rm -i --cap-drop ALL --read-only --security-opt no-new-privileges \
//	  --tmpfs /tmp:rw,exec,size=SIZE -v IN:/in:ro -v OUT:/out \
//	  -v ASSEMBLER:/usr/local/bin/admrl-assemble:ro IMAGE \
//	  admrl-assemble assemble --spec /in/build.json
//
// RunAssemble verifies the inputs (sha256), the board (package board, IMG
// only) and the registry credentials on stdin, pulls one archive per
// distinct image digest, assembles with media.Assemble and writes the result
// into the output directory by rename. It never needs a mount, a loop device,
// a capability or anything of the dashboard build worker's environment.
//
// RunBoardCheck validates DTS sources with the release's SDK validator
// (package boardsdk), as the dashboard's board-compiler does.
package assembler
