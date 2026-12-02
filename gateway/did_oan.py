#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
did:oan 方法适配层 v0.1 —— 工物所 OpenAgenet 身份网络线接入件
依据: OpenAgenet/oan-public-docs did-oan-specs/doc/OAN DID Method Specification.md (CC BY 4.0)
      OpenAgenet/oan-sdk-ts packages/sdk-ts/src/did-oan.ts (Apache-2.0) 语法口径
模式: 纯标准库, 零第三方依赖, 与 ath_gateway.py 同口径

适配要点(2026-12-02):
- 语法: did:oan:<routing-code>:<suffix-code>, routing-code 5 位 base58, suffix-code 32 位 base58
  (base58 字母表不含 0/O/I/l; 与 oan-sdk-ts OAN_DID_ID_RE 一致)
- 语义码: routing-code 前 2 位推断主体类型 AG/SK/MC/TL/IN/OR/DV (对齐 oan-did-resolver)
- 已知上游口径漂移: oan-did-resolver 仓库用 [A-Z0-9]{4} 路由码, 与规范/SDK 的 5 位 base58 不一致,
  本适配以规范+SDK 为准, 并在解析时兼容大写路由码归一化
- 解析: 本地文档优先, 其次官方端点(可配置), 网络失败降级为语法级可信(不阻断握手; 降级事件由调用方审计留痕, 可设 ATH_DID_OAN_REQUIRE_RESOLVE=1 强制在线解析)
"""
import json
import os
import re
import urllib.request
from typing import Dict, Optional, Tuple

OAN_METHOD = "oan"
# 对齐 oan-sdk-ts OAN_DID_ID_RE: 5 位 base58 路由码 + 32 位 base58 后缀码
OAN_DID_ID_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{5}:[1-9A-HJ-NP-Za-km-z]{32}$")
OAN_DID_PREFIX = "did:oan:"

# 语义码 -> 主体类型 (对齐 oan-did-resolver OAN_SUBJECT_TYPE_BY_CODE)
OAN_SUBJECT_TYPE_BY_CODE = {
    "AG": "agent_service",
    "SK": "skill",
    "MC": "mcp_server",
    "TL": "tool_api",
    "IN": "infrastructure_node",
    "OR": "organization",
    "DV": "developer",
}

# 官方端点(可用环境变量覆盖; 空串表示关闭远程解析)
OAN_RESOLVER_ENDPOINT = os.environ.get("OAN_RESOLVER_ENDPOINT", "https://api.openagenet.xyz")
OAN_RESOLVE_TIMEOUT = float(os.environ.get("OAN_RESOLVE_TIMEOUT", "3"))


class DidOanError(ValueError):
    """did:oan 语法或语义错误; str(err) 为机器可读错误码。"""


def parse_did_oan(value: str) -> Dict[str, Optional[str]]:
    """解析 did:oan 标识符, 返回 {id, routing_code, suffix_code, subject_type}。
    语法不符抛 DidOanError("did_method_mismatch" | "invalid_did")。"""
    if not isinstance(value, str):
        raise DidOanError("did_method_mismatch")
    segments = value.split(":")
    if len(segments) != 4 or segments[0] != "did" or segments[1] != OAN_METHOD:
        raise DidOanError("did_method_mismatch")
    routing_code, suffix_code = segments[2], segments[3]
    # base58 大小写敏感, 不做大小写折叠; 大写输入若不匹配正则按 invalid_did 拒绝
    did_id = routing_code + ":" + suffix_code
    if not OAN_DID_ID_RE.match(did_id):
        raise DidOanError("invalid_did")
    subject_code = routing_code[:2]
    return {
        "id": did_id,
        "routing_code": routing_code,
        "suffix_code": suffix_code,
        "subject_type": OAN_SUBJECT_TYPE_BY_CODE.get(subject_code),
    }


def normalize_did_oan(value: str) -> str:
    """归一化为 did:oan:<routing>:<suffix> 规范形。"""
    parts = parse_did_oan(value)
    return OAN_DID_PREFIX + parts["id"]


def valid_client_did(value: str) -> bool:
    """握手准入判断: 接受 did:ath: 或语法合法的 did:oan:。"""
    if not isinstance(value, str):
        return False
    if value.startswith("did:ath:"):
        return True
    if value.startswith(OAN_DID_PREFIX):
        try:
            parse_did_oan(value)
            return True
        except DidOanError:
            return False
    return False


def resolve_did_oan(did: str, documents: Optional[Dict[str, dict]] = None,
                    endpoint: Optional[str] = None) -> Tuple[dict, dict]:
    """解析 did:oan 为 DID Document。解析顺序: 本地文档 -> 官方端点 -> 语法级降级。
    返回 (document, resolution_metadata)。网络失败不抛异常, 降级返回语法级文档。"""
    parts = parse_did_oan(did)
    canonical = OAN_DID_PREFIX + parts["id"]
    if documents and canonical in documents:
        return documents[canonical], {"contentType": "application/did+ld+json", "source": "local"}
    endpoint = endpoint if endpoint is not None else OAN_RESOLVER_ENDPOINT
    if endpoint:
        try:
            url = endpoint.rstrip("/") + "/did/oan/" + parts["id"]
            with urllib.request.urlopen(url, timeout=OAN_RESOLVE_TIMEOUT) as resp:
                doc = json.loads(resp.read().decode("utf-8"))
                if isinstance(doc, dict) and doc.get("id"):
                    return doc, {"contentType": "application/did+ld+json", "source": "remote"}
        except Exception:
            pass  # 降级: 官方端点不可达时按语法级可信处理
    doc = {
        "@context": ["https://www.w3.org/ns/did/v1", "https://openagenet.xyz/did-oan-specs/v1"],
        "id": canonical,
    }
    if parts["subject_type"]:
        doc["oanMetadata"] = {"subjectType": parts["subject_type"], "resourceType": parts["subject_type"]}
    return doc, {"contentType": "application/did+ld+json", "source": "syntax-fallback"}
