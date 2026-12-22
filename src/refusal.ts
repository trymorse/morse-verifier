export type ProxyCheck =
	| "doc_chain"
	| "doc_clock_ahead"
	| "doc_clock_behind"
	| "doc_image"
	| "doc_key"
	| "doc_other"
	| "doc_signature"
	| "doc_stale"
	| "doc_unpinned"
	| "doc_unreadable"
	| "no_instance";

export class AttestationRefusal extends Error {
	override name = "AttestationRefusal";
	constructor(
		readonly check: ProxyCheck,
		message: string,
	) {
		super(message);
	}
}
