-- agentgateway v1.7.0 request log tables, copied from a Gate 1 database (indexes omitted).
CREATE TABLE request_logs (
	id TEXT PRIMARY KEY,
	started_at TEXT NOT NULL,
	completed_at TEXT NOT NULL,
	duration_ms INTEGER NOT NULL,
	trace_id TEXT,
	span_id TEXT,
	http_status INTEGER,
	error TEXT,
	gen_ai_operation_name TEXT,
	gen_ai_provider_name TEXT,
	gen_ai_request_model TEXT,
	gen_ai_response_model TEXT,
	input_tokens INTEGER,
	output_tokens INTEGER,
	total_tokens INTEGER,
	cost REAL,
	agentgateway_user TEXT,
	agentgateway_group TEXT,
	user_agent_name TEXT,
	has_payload INTEGER NOT NULL,
	attributes_json TEXT NOT NULL
, cache_read_input_tokens INTEGER, cache_creation_input_tokens INTEGER, reasoning_tokens INTEGER, time_to_first_token_ms REAL, time_per_output_token_ms REAL);
CREATE TABLE request_log_payloads (
	log_id TEXT PRIMARY KEY REFERENCES request_logs(id) ON DELETE CASCADE,
	request_prompt_json TEXT,
	response_completion_json TEXT
);
