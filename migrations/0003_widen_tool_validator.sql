-- TOOL_VALIDATOR now serves both directions.
--
-- Phase 5 strips inbound tools the registry cannot classify and files a row per
-- unknown name, so the source is no longer outbound-only. direction is what
-- distinguishes the two cases: INBOUND is a registry that has fallen behind the
-- agent, OUTBOUND (phase 6) is a model calling a tool it was not offered.
UPDATE violation_sources
   SET description = 'Tool name checked against the capability registry; INBOUND = unregistered tool stripped from the request, OUTBOUND = tool_call outside the allowlist'
 WHERE source = 'TOOL_VALIDATOR';
