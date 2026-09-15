"""Tests for the automated enforcement trigger system."""

import threading

from app.services.enforcer import (
    ACTION_BLOCK_IP,
    ACTION_SEND_WEBHOOK,
    ENFORCEMENT_RULES,
    EnforcementAction,
    Enforcer,
)


class TestEnforcementRules:
    def test_all_rules_have_required_fields(self):
        for rule in ENFORCEMENT_RULES:
            assert "alert_rule_names" in rule
            assert "actions" in rule
            assert "min_severity" in rule
            assert "cooldown_seconds" in rule
            assert isinstance(rule["alert_rule_names"], list)
            assert len(rule["alert_rule_names"]) > 0
            assert isinstance(rule["actions"], list)
            assert len(rule["actions"]) > 0

    def test_c2_rule_has_block_and_webhook(self):
        c2_rule = [r for r in ENFORCEMENT_RULES if "c2_beaconing" in r["alert_rule_names"]]
        assert len(c2_rule) == 1
        assert ACTION_BLOCK_IP in c2_rule[0]["actions"]
        assert ACTION_SEND_WEBHOOK in c2_rule[0]["actions"]

    def test_severity_order(self):
        from app.services.enforcer import SEVERITY_ORDER

        assert (
            SEVERITY_ORDER["low"]
            < SEVERITY_ORDER["medium"]
            < SEVERITY_ORDER["high"]
            < SEVERITY_ORDER["critical"]
        )


class TestEnforcerEvaluate:
    def test_no_match_returns_empty(self):
        enforcer = Enforcer()
        alert = {"rule_name": "nonexistent", "severity": "high"}
        actions = enforcer.evaluate_alert(alert)
        assert actions == []

    def test_match_returns_action(self):
        enforcer = Enforcer()
        alert = {
            "rule_name": "brute_force_ssh",
            "severity": "high",
            "source_ip": "10.0.0.99",
            "message": "SSH brute force detected",
        }
        actions = enforcer.evaluate_alert(alert)
        assert len(actions) > 0
        assert actions[0].action_type == ACTION_BLOCK_IP
        assert actions[0].target == "10.0.0.99"

    def test_low_severity_does_not_match_high_rule(self):
        enforcer = Enforcer()
        alert = {
            "rule_name": "brute_force_ssh",
            "severity": "low",
            "source_ip": "10.0.0.99",
        }
        actions = enforcer.evaluate_alert(alert)
        assert actions == []

    def test_cooldown_prevents_duplicate(self):
        enforcer = Enforcer()
        alert = {
            "rule_name": "brute_force_ssh",
            "severity": "high",
            "source_ip": "10.0.0.99",
        }
        actions1 = enforcer.evaluate_alert(alert)
        assert len(actions1) == 1
        actions2 = enforcer.evaluate_alert(alert)
        assert len(actions2) == 0

    def test_different_target_no_cooldown(self):
        enforcer = Enforcer()
        alert1 = {"rule_name": "brute_force_ssh", "severity": "high", "source_ip": "10.0.0.1"}
        alert2 = {"rule_name": "brute_force_ssh", "severity": "high", "source_ip": "10.0.0.2"}
        a1 = enforcer.evaluate_alert(alert1)
        a2 = enforcer.evaluate_alert(alert2)
        assert len(a1) == 1
        assert len(a2) == 1

    def test_c2_alert_invokes_block_ip(self):
        enforcer = Enforcer()
        alert = {
            "rule_name": "c2_beaconing",
            "severity": "critical",
            "source_ip": "10.0.0.50",
            "message": "C2 beaconing detected",
        }
        actions = enforcer.evaluate_alert(alert)
        assert len(actions) >= 1
        types = [a.action_type for a in actions]
        assert ACTION_BLOCK_IP in types


class TestEnforcerLog:
    def test_action_log_records_actions(self):
        enforcer = Enforcer()
        alert = {
            "rule_name": "brute_force_ssh",
            "severity": "high",
            "source_ip": "10.0.0.77",
        }
        enforcer.evaluate_alert(alert)
        log = enforcer.get_action_log()
        assert len(log) >= 1
        assert log[0]["action_type"] == ACTION_BLOCK_IP
        assert log[0]["target"] == "10.0.0.77"

    def test_action_log_limit(self):
        enforcer = Enforcer()
        for i in range(10):
            enforcer.evaluate_alert(
                {
                    "rule_name": "brute_force_ssh",
                    "severity": "high",
                    "source_ip": f"10.0.0.{i}",
                }
            )
        log = enforcer.get_action_log(limit=3)
        assert len(log) == 3

    def test_action_log_includes_success(self):
        enforcer = Enforcer()
        enforcer.evaluate_alert(
            {
                "rule_name": "brute_force_ssh",
                "severity": "high",
                "source_ip": "10.0.0.88",
            }
        )
        log = enforcer.get_action_log()
        assert "success" in log[0]
        assert "executed_at" in log[0]

    def test_stats(self):
        enforcer = Enforcer()
        enforcer.evaluate_alert(
            {
                "rule_name": "brute_force_ssh",
                "severity": "high",
                "source_ip": "10.0.0.1",
            }
        )
        stats = enforcer.get_stats()
        assert stats["total_actions"] >= 1
        assert stats["by_type"].get(ACTION_BLOCK_IP, 0) >= 1


class TestEnforcementAction:
    def test_action_dataclass_defaults(self):
        action = EnforcementAction(
            action_type=ACTION_BLOCK_IP,
            target="10.0.0.1",
            reason="test",
            severity="high",
        )
        assert action.success is False
        assert action.error is None
        assert action.source_alert_id is None
        assert action.executed_at is not None

    def test_cooldowns_thread_safe(self):
        enforcer = Enforcer()
        results = []

        def fire():
            for _ in range(3):
                results.append(
                    enforcer.evaluate_alert(
                        {
                            "rule_name": "brute_force_ssh",
                            "severity": "high",
                            "source_ip": "10.0.0.99",
                        }
                    )
                )

        threads = [threading.Thread(target=fire) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        total_actions = sum(len(r) for r in results)
        assert total_actions < 15, f"{total_actions} actions (expected fewer than 15 with cooldown)"
