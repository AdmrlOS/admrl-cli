// Package board puts a signed board (device tree) onto Admiral IMG media:
// the dashboard build worker (Shipwright) and the standalone assembler
// (`admrl build`, package assembler) share it, so a board medium is written
// the same way whoever builds it.
//
// The order is fixed and every step refuses rather than guesses:
//
//  1. VerifyArtifact: shape, the binding to the base media's target and
//     board base release, the key's scope and the tagged signatures.
//  2. VerifyDispatchMetadata and VerifiedDispatchFiles: both slot tuples
//     authenticated, then each selector and its signature downloaded by the
//     signed sha256 and size (Download, HTTPS only, bounded).
//  3. SlotFiles: the complete expectation for both boot slots, re-read from
//     disk and re-bound to the artifact, before any write.
//  4. BootSlotsHook (media.Hooks.BootSlots): the image's layout and ranges
//     checked, the loader rule applied (HoldsLoader, CheckStatementBase),
//     every file created and read back in both slots, then both slots read
//     again in a separate pass, before DATA is touched.
//
// AssignmentJSON is board.json on DATA. ProducerRelease reads the base IMG's
// producer receipt (board-producer.json) when the caller has no released
// base_media record. ParseFDT is a strict, bounded device tree reader.
package board
