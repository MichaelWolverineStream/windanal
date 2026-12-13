"""windanal — Windows event-log analysis: normal-use profiling and anomaly detection."""

__version__ = "0.1.0"
# dashboard_data.json contract version (the collection format has its own, see schema/collection.schema.json).
# 2: activity.usual_hours replaces activity.active_hours; adds summary and glossary.
SCHEMA_VERSION = 2

CATEGORIES = (
    "auth", "process", "service", "persistence", "network", "firewall", "security_product",
    "scripting", "software", "device", "system", "health", "integrity", "other",
)

SEVERITIES = ("info", "low", "medium", "high")

TAGS = frozenset({
    # sessions
    "session_logon", "session_logoff", "session_lock", "session_unlock", "session_disconnect", "session_reconnect",
    # power
    "boot", "shutdown", "unexpected_shutdown", "sleep", "wake",
    # process
    "process_start", "process_end",
    # services
    "service_installed", "service_state", "service_start_type", "service_failure",
    # persistence
    "task_created", "task_deleted", "task_updated", "task_run", "wmi_persistence", "autorun_run",
    # network
    "net_connect", "net_disconnect", "vpn_connect", "vpn_disconnect", "net_outbound", "net_inbound",
    "dns_query", "remote_access",
    # firewall
    "fw_rule_change", "fw_setting_change", "fw_block",
    # auth
    "logon_success", "logon_failure", "logoff", "explicit_creds", "special_privileges", "account_change",
    "group_change", "lockout", "credential_validation",
    # security product
    "av_detection", "av_action", "av_config_change", "av_disabled", "code_integrity",
    # scripting
    "script_block", "ps_engine_start", "ps_pipeline",
    # software
    "install", "uninstall", "driver_install", "update_install",
    # devices
    "device_connect", "device_disconnect",
    # health
    "app_crash", "app_hang", "bugcheck", "disk_error", "hw_error",
    # integrity
    "time_change", "log_cleared", "audit_policy_change", "eventlog_stopped",
})

ENTITIES = (
    "user", "user_domain", "target_user", "logon_type", "logon_id", "src_ip", "src_port", "src_host",
    "dst_ip", "dst_port", "dst_host", "protocol", "direction", "image", "parent_image", "cmdline",
    "pid_data", "service", "service_path", "start_type", "task_name", "url", "bytes_sent", "bytes_recv",
    "file_path", "hash", "status", "rule_name", "threat_name", "app", "network_name", "ssid", "device",
    "query", "result", "script_text", "privileges",
)

DERIVED_ENTITIES = ("image_name", "parent_name", "image_norm")
