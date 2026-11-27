-- 1st.ANT agent persistence schema (Supabase / Postgres)
-- Applied to project: ANT_AGENT
-- Idempotent: safe to re-run. Session ids are the agent's own ChatStore ids
-- (12-hex strings), so no uuid mapping is needed.

-- One row per agent run (interactive session, single task, or CTF batch).
create table if not exists ant_sessions (
  id           text primary key,
  started_at   timestamptz not null default now(),
  ended_at     timestamptz,
  title        text,
  goal         text,
  mode         text,                 -- interactive | task | ctf | health
  backend      text,
  model        text,
  status       text not null default 'running',  -- running | done | failed | cancelled
  meta         jsonb not null default '{}'::jsonb
);

-- Conversation transcript (system / user / assistant / tool).
create table if not exists ant_messages (
  id           bigint generated always as identity primary key,
  session_id   text references ant_sessions(id) on delete cascade,
  created_at   timestamptz not null default now(),
  role         text not null,
  content      text,
  tool_name    text,
  tokens_in    int,
  tokens_out   int,
  meta         jsonb not null default '{}'::jsonb
);
create index if not exists ant_messages_session_idx on ant_messages(session_id, id);

-- Every tool invocation (name, args, outcome, timing).
create table if not exists ant_tool_calls (
  id             bigint generated always as identity primary key,
  session_id     text,
  created_at     timestamptz not null default now(),
  tool           text not null,
  args           jsonb not null default '{}'::jsonb,
  ok             boolean,
  duration_ms    int,
  result_excerpt text
);
create index if not exists ant_tool_calls_session_idx on ant_tool_calls(session_id, id);

-- Key/value findings (replaces memory.json "findings").
create table if not exists ant_findings (
  id           bigint generated always as identity primary key,
  session_id   text,
  created_at   timestamptz not null default now(),
  key          text not null,
  value        text,
  unique (session_id, key)
);

-- Free-form notes.
create table if not exists ant_notes (
  id           bigint generated always as identity primary key,
  session_id   text,
  created_at   timestamptz not null default now(),
  text         text not null
);

-- Completed task summaries (replaces memory.json "results").
create table if not exists ant_results (
  id           bigint generated always as identity primary key,
  session_id   text,
  created_at   timestamptz not null default now(),
  task         text not null,
  summary      text
);

-- LLM token usage per call (feeds usage_report).
create table if not exists ant_usage (
  id           bigint generated always as identity primary key,
  session_id   text,
  created_at   timestamptz not null default now(),
  backend      text,
  model        text,
  tokens_in    int default 0,
  tokens_out   int default 0
);

-- Skill activations (which SKILL.md the agent loaded and when).
create table if not exists ant_skills (
  id           bigint generated always as identity primary key,
  session_id   text,
  created_at   timestamptz not null default now(),
  skill        text not null
);

-- RLS on by default. The agent connects with the service-role key, which
-- bypasses RLS; enabling it keeps the public/anon surface closed.
alter table ant_sessions   enable row level security;
alter table ant_messages   enable row level security;
alter table ant_tool_calls enable row level security;
alter table ant_findings   enable row level security;
alter table ant_notes      enable row level security;
alter table ant_results    enable row level security;
alter table ant_usage      enable row level security;
alter table ant_skills     enable row level security;
