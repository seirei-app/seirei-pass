import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeHeader, encodeHeadStatement, labelled } from "../conformance/client.ts";
import { type Bytes, DecodeError, toHex } from "../src/core/bytes.ts";
import { decodeHeader, decodeHeadStatement, enc } from "../src/core/codec.ts";
import { assertFields, decodeHex, readCases } from "./vector-runner.ts";

type Structure = {
	group: "head-statement" | "operation-header";
	name: string;
	label: "head-statement" | "operation";
	size: number;
	decode: (bytes: Bytes) => Record<string, unknown>;
	/** The encoder of the conformance suite, which shares no code with the server. */
	encode: (bytes: Bytes) => Uint8Array;
};

const structures: Structure[] = [
	{
		group: "operation-header",
		name: "OperationHeader",
		label: "operation",
		size: 131,
		decode(bytes) {
			const header = decodeHeader(bytes);
			return {
				protocol_version: header.protocolVersion,
				vault_id: toHex(header.vaultId),
				seq: String(header.seq),
				prev_hash: toHex(header.prevHash),
				kind: header.kind,
				epoch: header.epoch,
				device_id: toHex(header.deviceId),
				payload_length: header.payloadLength,
				payload_hash: toHex(header.payloadHash),
			};
		},
		encode(bytes) {
			const { protocolVersion, ...fields } = decodeHeader(bytes);
			return encodeHeader({ version: protocolVersion, ...fields });
		},
	},
	{
		group: "head-statement",
		name: "HeadStatement",
		label: "head-statement",
		size: 98,
		decode(bytes) {
			const statement = decodeHeadStatement(bytes);
			return {
				protocol_version: statement.protocolVersion,
				vault_id: toHex(statement.vaultId),
				device_id: toHex(statement.deviceId),
				seq: String(statement.seq),
				head_hash: toHex(statement.headHash),
				issued_at: String(statement.issuedAt),
			};
		},
		encode(bytes) {
			const { protocolVersion, ...fields } = decodeHeadStatement(bytes);
			return encodeHeadStatement({ version: protocolVersion, ...fields });
		},
	},
];

for (const { group, name, label, size, decode, encode } of structures) {
	test(`every ${group} vector gives the expected result`, () => {
		const operations = new Set<string>();
		for (const { id, operation, input, output, error, ...rest } of readCases(group)) {
			assertFields(rest, "comment", "section");
			assert.equal(input.structure, name, id);
			operations.add(operation);
			if (operation === "encode") {
				assertFields(input, "structure", "fields");
				assertFields(output, "bytes", "layout", "labelled");
				assert.equal(error, undefined, id);
				const bytes = decodeHex(output.bytes);
				assert.equal(bytes.length, size, id);
				assert.deepEqual(decode(bytes), input.fields, id);
				assert.equal(toHex(encode(bytes)), output.bytes, id);
				assert.equal(toHex(enc(label, bytes)), output.labelled, id);
				assert.equal(toHex(labelled(label, bytes)), output.labelled, id);
				assertLayout(output.layout, input.fields, bytes, id);
			} else {
				assert.equal(operation, "decode", id);
				assertFields(input, "structure", "bytes");
				assert.equal(output, undefined, id);
				// The server has one error for all of these. The code in the file is for the app.
				assert.match(error, /^E_(?:TRUNCATED|TRAILING|VALUE)$/, id);
				assert.throws(() => decode(decodeHex(input.bytes)), DecodeError, id);
			}
		}
		assert.deepEqual([...operations].sort(), ["decode", "encode"]);
	});
}

/** Reads each field at its own offset, without a decoder. */
function assertLayout(
	layout: { field: string; offset: number; length: number }[],
	fields: Record<string, unknown>,
	bytes: Bytes,
	id: string,
): void {
	let end = 0;
	const read = layout.map(({ field, offset, length }): [string, unknown] => {
		assert.equal(offset, end, `${id} ${field}`);
		end = offset + length;
		const hex = toHex(bytes.subarray(offset, end));
		if (length >= 16) return [field, hex];
		return [field, length === 8 ? String(BigInt(`0x${hex}`)) : Number(`0x${hex}`)];
	});
	assert.equal(end, bytes.length, id);
	assert.deepEqual(Object.fromEntries(read), fields, id);
}
