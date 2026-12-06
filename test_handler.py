from __future__ import annotations
import pytest
from handler import execute_action, handle_webhook

def test_audit_dispute_evidence_score_default_payload():
    payload = {
        "dispute_id": "dp_1NxyZ92eZvKYlo2C7x8b9F1A",
        "charge_id": "ch_3NxyZ92eZvKYlo2C7x8vK0mN3",
        "merchant_account_id": "acct_1928374650",
        "require_ce3_mod_score": 85,
        "auto_submit_rebuttal": True,
        "customer_ip_match": True
    }
    tenant_ctx = {"tenant_id": "tenant_abc", "access_token": "tok_123"}
    
    result = execute_action("audit_dispute_evidence_score", payload, tenant_ctx)
    
    assert result["action"] == "audit_dispute_evidence_score"
    assert result["status"] == "success"
    assert result["dispute_id"] == "dp_1NxyZ92eZvKYlo2C7x8b9F1A"
    assert result["charge_id"] == "ch_3NxyZ92eZvKYlo2C7x8vK0mN3"
    assert result["tenant_id"] == "tenant_abc"
    
    scoring = result["scoring_results"]
    assert scoring["ce3_score"] == 100.0
    assert scoring["required_score"] == 85.0
    assert scoring["ce3_compliant"] is True
    assert scoring["compactor_win_probability_boost_pct"] == 84.0
    assert "ip_geolocation_parity" in scoring["evidence_breakdown"]
    assert "device_fingerprint_match" in scoring["evidence_breakdown"]
    assert "digital_delivery_audit_trail" in scoring["evidence_breakdown"]
    assert "Ready for automatic CE3.0 package compilation" in result["recommendation"]

def test_secondary_actions_b2b_edge_cases():
    tenant_ctx = {"tenant_id": "tenant_xyz", "access_token": "bearer_token_val"}
    
    # Test compile_ce3_compliance_package with invalid tax ID (mod11 failure)
    payload_compile = {
        "merchant_account_id": "acct_999",
        "customer_tax_id": "11111111111", # Invalid CNPJ/CPF
        "customer_ip_match": False,
        "device_fingerprint": "",
        "digital_delivery_log": False,
        "require_ce3_mod_score": 40.0
    }
    res_compile = execute_action("compile_ce3_compliance_package", payload_compile, tenant_ctx)
    assert res_compile["action"] == "compile_ce3_compliance_package"
    assert res_compile["status"] == "success"
    assert res_compile["ready_for_submission"] is False
    assert res_compile["compliance_package"]["regulatory_validation"]["mod11_checksum_valid"] is False

    # Test submit_automatic_stripe_rebuttal with auto_submit false
    payload_submit = {
        "dispute_id": "dp_test_999",
        "auto_submit_rebuttal": False,
        "customer_ip_match": True,
        "require_ce3_mod_score": 40.0
    }
    res_submit = execute_action("submit_automatic_stripe_rebuttal", payload_submit, tenant_ctx)
    assert res_submit["action"] == "submit_automatic_stripe_rebuttal"
    assert res_submit["auto_submitted"] is False
    assert res_submit["stripe_api_sync_executed"] is False
    assert "manual approval required" in res_submit["message"]

def test_handle_webhook_stripe_envelope():
    webhook_payload = {
        "id": "evt_1NxyZ9",
        "object": "event",
        "type": "charge.dispute.created",
        "data": {
            "object": {
                "dispute_id": "dp_webhook_01",
                "charge_id": "ch_webhook_01",
                "customer_ip_match": True,
                "require_ce3_mod_score": 50
            }
        }
    }
    tenant_ctx = {"tenant_id": "tenant_webhook"}
    
    res = handle_webhook("charge.dispute.created", webhook_payload, tenant_ctx)
    
    assert res["handled"] is True
    assert res["event_type"] == "charge.dispute.created"
    assert res["mapped_action"] == "audit_dispute_evidence_score"
    assert isinstance(res["timestamp"], str)
    
    exec_res = res["execution_result"]
    assert exec_res["status"] == "success"
    assert exec_res["dispute_id"] == "dp_webhook_01"
    assert exec_res["scoring_results"]["ce3_compliant"] is True

def test_boundary_and_invalid_value_resilience():
    # Test invalid action name (defaults fallback to audit)
    tenant_ctx = {"tenant_id": "tenant_fallback"}
    payload = {"dispute_id": "dp_fallback", "customer_ip_match": False}
    
    res_unknown = execute_action("non_existent_action_name", payload, tenant_ctx)
    assert res_unknown["action"] == "audit_dispute_evidence_score"
    assert res_unknown["status"] == "success"
    
    # Test invalid argument types raises ValueError
    with pytest.raises(ValueError):
        execute_action("audit_dispute_evidence_score", "not_a_dict", tenant_ctx)

    with pytest.raises(ValueError):
        execute_action("audit_dispute_evidence_score", payload, "not_a_dict")

    # Test handle_webhook with malformed payload
    res_malformed = handle_webhook("order.created", "not_a_dict_payload", tenant_ctx)
    assert res_malformed["handled"] is True
    assert res_malformed["mapped_action"] == "compile_ce3_compliance_package"
    assert res_malformed["execution_result"]["status"] == "success"