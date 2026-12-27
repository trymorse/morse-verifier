// why: internal/door/trust.go pins these keys, each a transparency log's published verifier key,
// "name+hash+base64(0x04 || Ed25519 key)", and who runs it.
export const PINS_WITNESS_KEYS = [
	[
		"krabbel.ct.ipng.ch+4b10dbd8+BO4sLOtnhktlqMCejDx9C5LDd+/xZxbmBb6BP9ZD2Def",
		"IPng Networks",
	],
	[
		"staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL",
		"TrustFabric",
	],
	[
		"witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
		"Mullvad VPN",
	],
	[
		"witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G",
		"Geomys",
	],
] as const;
