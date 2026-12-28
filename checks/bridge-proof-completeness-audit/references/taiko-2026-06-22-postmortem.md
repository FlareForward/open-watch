# Taiko bridge incident, 2026-06-22

Taiko reported a bridge and chain-state verification incident on 2026-06-22 after an attacker used the permissionless proving path to submit forged state. The public account and recovery timeline appear in [Taiko Security Incident: A Postmortem and Next Steps](https://www.paragraph.com/%40taiko-labs/taiko-security-incident-a-postmortem-and-next-steps).

The incident showed that a proof-shaped input can satisfy a destination-side acceptance path without establishing the intended source-chain fact. Taiko later closed the attack path, recollateralized the bridge, and scheduled an upgrade that made a zero-knowledge proof mandatory for every block.

The check draws a general proof-completeness pattern from the incident. A destination-side state change is suspect when proof bytes are not passed through a required verifier, a verifier result is ignored, verification is conditional on nonempty bytes, the root is caller supplied, important message fields are omitted from the leaf, or replay state is updated only after an external call.

For Flare FDC consumers, the analogous pattern is the use of populated attestation fields without a successful verification result rooted in trusted FDC state. The relevant binding includes the attestation type, source id, voting round or finality, payload schema, destination consumer, and replay domain.
