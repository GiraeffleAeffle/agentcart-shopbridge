from __future__ import annotations

import datetime as dt
import importlib.util
import pathlib
import sys
import unittest
from typing import Any


ROOT = pathlib.Path(__file__).resolve().parents[2]
RPC_PATH = ROOT / "gateway/shopbridge-direct-skill/scripts/shopbridge_onchain_rpc.py"


def _load_rpc():
    spec = importlib.util.spec_from_file_location("shopbridge_onchain_rpc", RPC_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rpc = _load_rpc()


def _sel(signature: str) -> str:
    return "0x" + rpc.keccak256(signature.encode("utf-8")).hex()[:8]


def _word_uint(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def _word_addr(address: str) -> bytes:
    return bytes(12) + bytes.fromhex(address[2:])


def _word_bytes32(value: str) -> bytes:
    return bytes.fromhex(value[2:])


def _encode_string(text: str) -> str:
    encoded = text.encode("utf-8")
    pad = (32 - (len(encoded) % 32)) % 32
    return "0x" + (_word_uint(32) + _word_uint(len(encoded)) + encoded + bytes(pad)).hex()


def _encode_v3_record(
    *,
    entity_id: str,
    controller: str,
    domain_hash: str,
    manifest_hash: str,
    rail_mask: int,
    updated_at: int,
    expires_at: int,
    generation: int,
    threshold: int,
    status: int,
) -> str:
    payload = (
        _word_bytes32(entity_id)
        + _word_addr(controller)
        + _word_bytes32(domain_hash)
        + _word_bytes32(manifest_hash)
        + _word_uint(rail_mask)
        + _word_uint(updated_at)
        + _word_uint(expires_at)
        + _word_uint(generation)
        + _word_uint(threshold)
        + _word_uint(status)
    )
    return "0x" + payload.hex()


def _encode_v3_entity(
    *,
    primary_admin: str,
    created_at: int,
    quarantined_until: int,
    banned: bool,
    active_count: int,
    erc8004_agent_id: int,
) -> str:
    payload = (
        _word_addr(primary_admin)
        + _word_uint(created_at)
        + _word_uint(quarantined_until)
        + _word_uint(1 if banned else 0)
        + _word_uint(active_count)
        + _word_uint(erc8004_agent_id)
    )
    return "0x" + payload.hex()


class ShopBridgeV3DiscoveryTests(unittest.TestCase):
    def test_v3_base_discovery_filters_by_region_bucket_rail_mask_and_quarantine(self) -> None:
        registry_addr = "0x1111111111111111111111111111111111111111"
        index_addr = "0x2222222222222222222222222222222222222222"
        registry_code = "0x60016001"
        index_code = "0x60026002"
        registry_code_hash = "0x" + rpc.keccak256(bytes.fromhex(registry_code[2:])).hex()
        index_code_hash = "0x" + rpc.keccak256(bytes.fromhex(index_code[2:])).hex()

        deploy_block = 1000
        finalized_block = 1050
        finalized_ts = 1_765_000_000
        deploy_hash = "0x" + "aa" * 32
        finalized_hash = "0x" + "bb" * 32

        cat_coffee = "0x" + rpc.keccak256(b"coffee").hex()
        bucket_coffee_de = rpc.v3_bucket_hash(cat_coffee, "DE")

        # Merchant 1: Eligible, supports x402-base + escrow, ERC-8004 agent #77
        r1 = "0x" + "11" * 32
        e1 = "0x" + "e1" * 32
        c1 = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        d1 = "0x" + rpc.keccak256(b"roaster-one.example").hex()
        m1 = "0x" + "a1" * 32
        mask1 = rpc.V3_RAIL_FLAGS["x402-base"] | rpc.V3_RAIL_FLAGS["escrow"] | rpc.V3_RAIL_FLAGS["stripe-mpp"]

        # Merchant 2: Eligible on-chain, but Stripe-only (lacks x402-base + escrow -> must be filtered out!)
        r2 = "0x" + "22" * 32
        e2 = "0x" + "e2" * 32
        c2 = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        d2 = "0x" + rpc.keccak256(b"stripe-only.example").hex()
        m2 = "0x" + "a2" * 32
        mask2 = rpc.V3_RAIL_FLAGS["stripe-mpp"]

        # Merchant 3: Supports x402-base + escrow, but QUARANTINED (isEligible = false -> must be excluded!)
        r3 = "0x" + "33" * 32
        e3 = "0x" + "e3" * 32
        c3 = "0xcccccccccccccccccccccccccccccccccccccccc"
        d3 = "0x" + rpc.keccak256(b"scammer.example").hex()
        m3 = "0x" + "a3" * 32
        mask3 = rpc.V3_RAIL_FLAGS["x402-base"] | rpc.V3_RAIL_FLAGS["escrow"]

        records_meta = {
            r1: (e1, c1, d1, m1, mask1, "https://roaster-one.example/record.json", True, 0, False, 77),
            r2: (e2, c2, d2, m2, mask2, "https://stripe-only.example/record.json", True, 0, False, 0),
            r3: (e3, c3, d3, m3, mask3, "https://scammer.example/record.json", False, finalized_ts + 86400, False, 0),
        }
        indexed_ids = [r1, r2, r3]
        bucket_entries = {
            bucket_coffee_de: [(r1, 1, mask1), (r2, 1, mask2), (r3, 1, mask3)],
        }
        domain_map = {d1: r1, d2: r2, d3: r3}
        entities_map = {
            e1: (c1, finalized_ts - 86400, 0, False, 1, 77),
            e2: (c2, finalized_ts - 86400, 0, False, 1, 0),
            e3: (c3, finalized_ts - 86400, finalized_ts + 86400, False, 1, 0),
        }

        def fake_rpc_call(url: str, *, method: str = "POST", payload: Any = None, **kwargs: Any) -> Any:
            requests = payload if isinstance(payload, list) else [payload]
            responses = []
            for req in requests:
                m = req["method"]
                params = req.get("params") or []
                if m == "eth_chainId":
                    result: Any = hex(8453)
                elif m == "web3_clientVersion":
                    result = "op-geth/1.101411.0"
                elif m == "eth_getBlockByNumber":
                    tag = params[0]
                    if tag in {"finalized", hex(finalized_block)}:
                        result = {"number": hex(finalized_block), "hash": finalized_hash, "timestamp": hex(finalized_ts)}
                    elif tag == hex(deploy_block):
                        result = {"number": hex(deploy_block), "hash": deploy_hash, "timestamp": hex(finalized_ts - 600)}
                    else:
                        raise AssertionError(f"unexpected block {tag}")
                elif m == "eth_getCode":
                    target = params[0].lower()
                    block = params[1]
                    if block == hex(deploy_block - 1):
                        result = "0x"
                    elif target == registry_addr:
                        result = registry_code
                    elif target == index_addr:
                        result = index_code
                    else:
                        result = "0x"
                elif m == "eth_call":
                    call_obj = params[0]
                    target = call_obj["to"].lower()
                    data = call_obj["data"].lower()
                    sel = data[:10]
                    arg = "0x" + data[10:]
                    if target == registry_addr:
                        if sel == _sel("indexedRecordCount()"):
                            result = "0x" + _word_uint(len(indexed_ids)).hex()
                        elif sel == _sel("indexedRecordIdAt(uint256)"):
                            idx = int(arg[2:], 16)
                            result = indexed_ids[idx]
                        elif sel == _sel("record(bytes32)"):
                            ent_id, ctrl, dhash, mhash, mask, _uri, _el, _q, _b, _a = records_meta[arg]
                            result = _encode_v3_record(
                                entity_id=ent_id, controller=ctrl, domain_hash=dhash, manifest_hash=mhash,
                                rail_mask=mask, updated_at=finalized_ts - 10, expires_at=finalized_ts + 86400 * 60,
                                generation=1, threshold=2, status=1,
                            )
                        elif sel == _sel("recordURI(bytes32)"):
                            result = _encode_string(records_meta[arg][5])
                        elif sel == _sel("isEligible(bytes32)"):
                            result = "0x" + _word_uint(1 if records_meta[arg][6] else 0).hex()
                        elif sel == _sel("entity(bytes32)"):
                            adm, crt, q_until, banned, acnt, agent_id = entities_map[arg]
                            result = _encode_v3_entity(
                                primary_admin=adm, created_at=crt, quarantined_until=q_until,
                                banned=banned, active_count=acnt, erc8004_agent_id=agent_id,
                            )
                        elif sel == _sel("activeRecordForDomain(bytes32)"):
                            result = domain_map[arg]
                        else:
                            raise AssertionError(f"unexpected registry eth_call {sel}")
                    elif target == index_addr:
                        if sel == _sel("registry()"):
                            result = "0x" + _word_addr(registry_addr).hex()
                        elif sel == _sel("bucketCount(bytes32)"):
                            result = "0x" + _word_uint(len(bucket_entries.get(arg, []))).hex()
                        elif sel == _sel("bucketEntryAt(bytes32,uint256)"):
                            bhash = "0x" + data[10:74]
                            idx = int(data[74:138], 16)
                            rid, gen, rmask = bucket_entries[bhash][idx]
                            result = "0x" + (_word_bytes32(rid) + _word_uint(gen) + _word_uint(rmask)).hex()
                        elif sel == _sel("bucketState(bytes32)"):
                            _e, _c, _d, mhash, rmask, *_rest = records_meta[arg]
                            result = "0x" + (
                                _word_bytes32(mhash) + _word_bytes32(bucket_coffee_de)
                                + _word_uint(1) + _word_uint(rmask) + _word_uint(1)
                            ).hex()
                        elif sel == _sel("isCurrent(bytes32)"):
                            result = "0x" + _word_uint(1).hex()
                        else:
                            raise AssertionError(f"unexpected index eth_call {sel}")
                    else:
                        raise AssertionError(f"unexpected eth_call target {target}")
                else:
                    raise AssertionError(f"unexpected RPC method {m}")
                responses.append({"jsonrpc": "2.0", "id": req["id"], "result": result})
            return responses if isinstance(payload, list) else responses[0]

        fetched_uris: list[str] = []

        def fake_record_loader(uri: str, expected_hash: str) -> dict[str, Any]:
            fetched_uris.append(uri)
            return {
                "domain": "roaster-one.example",
                "onchain_identity": {
                    "chain_id": "eip155:8453",
                    "registry_address": registry_addr,
                    "record_id": r1,
                    "controller": c1,
                    "domain_hash": d1,
                },
            }

        deployment = rpc.RegistryDeployment(
            rpc_url="https://rpc1.base.example",
            admission_witness_rpc_url="https://rpc2.base.example",
            chain_id=8453,
            registry_address=registry_addr,
            from_block=deploy_block,
            deployment_block_hash=deploy_hash,
            runtime_code_hash=registry_code_hash,
            discovery_facets_address=index_addr,
            discovery_facets_from_block=deploy_block,
            discovery_facets_deployment_block_hash=deploy_hash,
            discovery_facets_runtime_code_hash=index_code_hash,
            registry_version=3,
            discovery_region="DE",
            required_rail_mask=rpc.V3_RAIL_FLAGS["x402-base"] | rpc.V3_RAIL_FLAGS["escrow"],
        )

        projection = rpc.collect_finalized_events(
            deployment,
            record_loader=fake_record_loader,
            request_json=fake_rpc_call,
            now=lambda: dt.datetime.fromtimestamp(finalized_ts + 10, tz=dt.timezone.utc),
            record_candidate_limit=5,
            record_candidate_seed="test-seed-v3",
            category_hash_groups=[{cat_coffee}],
        )

        self.assertEqual(projection["chain_id"], "eip155:8453")
        self.assertEqual(projection["projection_origin"], "finalized_storage")
        self.assertEqual(projection["resolved_record_count"], 1)
        self.assertEqual(fetched_uris, ["https://roaster-one.example/record.json"])
        self.assertEqual(projection["record_selection"]["selected_record_ids"], [r1])
        # Verify rich V3 admission metadata (ERC-8004 ID, railMask, quarantine filtering)
        self.assertTrue(projection["admissions"][r1]["eligible"])
        self.assertEqual(projection["admissions"][r1]["erc8004_agent_id"], 77)
        self.assertEqual(projection["admissions"][r1]["rail_mask"], mask1)
        self.assertEqual(projection["admissions"][r1]["registry_version"], 3)
        self.assertFalse(projection["admissions"][r3]["eligible"])
        self.assertNotIn(r2, projection["admissions"])


if __name__ == "__main__":
    unittest.main()
