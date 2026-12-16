export type Role = 'admin' | 'member';
export type Mode = 'demo' | 'live';
export type EvidenceKind = 'observed' | 'configured' | 'inferred';
export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
  csrf_token: string;
  mode: Mode;
  /** Set for an administrator on the member portal address: where the console is. */
  console_url?: string | null;
}
export interface AuthConfig {
  mode: Mode;
  local_enabled: boolean;
  oidc_enabled: boolean;
  /** Which address this page was opened on. Absent on servers that only have one. */
  site?: 'console' | 'portal';
  /** The member portal's address when it is separate from the console. */
  portal_url?: string | null;
}
export interface Resource {
  id: string;
  name: string;
  kind: string;
  provider: string;
  source_id: string;
  site_id: string | null;
  observed_at: string;
  evidence_kind: EvidenceKind;
  classification: string;
  owner_id: string | null;
  attributes: Record<string, unknown>;
  /** The source it was collected from. Only the Map's answer carries it. */
  integration_id?: string;
  /** For a guest device, its state from the record of what was done. Only the Map's answer carries it. */
  guest_state?: GuestStanding;
}
/** A guest's state as the record has it. */
export interface GuestStanding {
  state: 'online' | 'waiting' | 'cut' | 'locked' | 'offline';
  /** True when the state follows from a change that was simulated: nothing changed at the source. */
  simulated?: boolean;
  /** The newest change when it did not take effect: decided while read-only, or not gone through. */
  attempt?: { action: 'cut' | 'lock' | 'restore' | 'admit'; execution: Execution } | null;
}
export interface Relationship {
  id: string;
  source: string;
  target: string;
  kind: string;
  provider: string;
  evidence_kind: EvidenceKind;
  observed_at: string;
  attributes: Record<string, unknown>;
}
export interface Graph {
  nodes: Resource[];
  edges: Relationship[];
}
export interface Finding {
  id: string;
  title: string;
  severity: string;
  summary: string;
  resource_ids: string[];
  relationship_ids: string[];
  evidence: string[];
  status: string;
}
/** What the server says about a source's key. The key itself never comes back. */
export interface SourceCredential {
  source: 'stored' | 'server';
  saved: boolean;
  saved_at: string | null;
  saved_by: string | null;
  revision: string | null;
  problem: string | null;
}
export interface Integration {
  id: string;
  provider: string;
  name: string;
  status: string;
  last_sync: string | null;
  last_error: string | null;
  config: Record<string, unknown>;
  secret_ref: string;
  credential?: SourceCredential;
  capabilities: string[];
  /** Display name of the kind of integration, from the server's catalog. */
  provider_name?: string;
  maturity?: string;
  /** Feature capabilities this source adds to Nyctr, by id. */
  provides?: string[];
  /** What the last stored collection could not read, in the integration's own words. */
  gaps?: { id: string; title: string; summary: string }[];
}
/** One thing Nyctr can do once a source that offers it is connected. */
export interface Capability {
  id: string;
  name: string;
  /** True when using it changes the source, so an operator must allow it first. */
  changes_provider: boolean;
}
/** One kind of integration this server ships, as declared by the integration itself. */
export interface CatalogProvider {
  id: string;
  name: string;
  summary: string;
  letter: string;
  tone: string;
  /** The source's own logo as an image `data:` address; empty when it declared none. */
  logo?: string;
  status: string;
  secret_hint: string;
  fields: {
    key: string;
    label: string;
    hint: string;
    placeholder: string;
    kind: string;
    required: boolean;
  }[];
  provides: Capability[];
  reads: { id: string; label: string }[];
  changes: string[];
  write_mode: WriteMode | 'none';
  /** Cautions about what a source of this kind tells Nyctr, in the integration's own words. */
  limits?: { id: string; title: string; summary: string }[];
  /** What a source of this kind never collects, each a few plain words. */
  not_collected?: string[];
}
/** What the finding rules check with the sources connected, and what is collected but never checked. */
export interface FindingChecks {
  checks: { text: string; active: boolean }[];
  not_checked: string[];
}
/**
 * Why a list of blocked sites may be empty or short. Carries no source, count, address or device,
 * and nothing in it changes because of a lookup assigned to a device.
 */
export interface BlockCoverage {
  /**
   * `none`: no connected source reports blocked lookups. `failed`: the latest collection of one
   * failed. `no`: one has not been collected yet. `yes`: every one has a working collection.
   */
  collected: 'none' | 'no' | 'failed' | 'yes';
  /** True when some stored lookup is assigned to no device, so no member can be shown it. */
  unassigned: boolean;
}
export interface Catalog {
  capabilities: Capability[];
  providers: CatalogProvider[];
}
/** One bounded connection check; a passed check is not a network posture assessment. */
export interface IntegrationDiagnosticCheck {
  id: string;
  label: string;
  status: 'passed' | 'failed' | 'unknown' | 'unavailable';
  category: string;
  summary: string;
  guidance: string | null;
}
/** Separates adapter implementation from evidence actually verified by this diagnostic run. */
export interface IntegrationDiagnosticCapability {
  id: string;
  label: string;
  implementation: 'implemented' | 'not_implemented';
  verification: 'verified' | 'unavailable' | 'unknown';
  summary: string;
}
/** Sanitized, transient results of an explicit administrator probe; no snapshot is imported. */
export interface IntegrationDiagnosticsReport {
  integration_id: string;
  provider: string;
  checked_at: string;
  duration_ms: number;
  outcome: 'verified' | 'partial' | 'failed';
  summary: string;
  read_only: true;
  checks: IntegrationDiagnosticCheck[];
  capabilities: IntegrationDiagnosticCapability[];
  evidence_gaps: { id: string; title: string; summary: string }[];
  snapshot_counts: { resources: number; relationships: number; observations: number } | null;
}
export interface Block {
  id: string;
  device_id: string | null;
  device_name: string;
  domain: string;
  source: string;
  reason: string;
  observed_at: string;
  expires_at: string;
  evidence_kind: EvidenceKind;
  attribution: string;
  risk_score: number | null;
  risk_explanation: string;
  risk_band: RiskBand;
  risk_category: string;
  risk_factors: RiskFactor[];
  reason_codes: string[] | null;
}
export type RiskBand = 'low' | 'medium' | 'high' | 'unknown';
/**
 * One page of blocked lookups, newest first. Everything but `rows` and `matching` describes
 * every lookup the caller may see, not the page: the server counts, the screen never does.
 */
export interface BlockList {
  rows: Block[];
  /** Hand back as `before` to read the next older page; null when there is none. */
  next: string | null;
  page_size: number;
  total: number;
  /** How many stored lookups pass the filter that was asked for. */
  matching: number;
  oldest_at: string | null;
  newest_at: string | null;
  counts: {
    band: Record<RiskBand, number>;
    /** By kind of source: how many it has stored, and how many of those name no device. */
    source: Record<string, { total: number; unnamed: number }>;
    named: number;
    unnamed: number;
  };
}
/** One explained contribution to a score. Null points mean the score is unknown. */
export interface RiskFactor {
  label: string;
  points: number | null;
}
export interface AccessRequest {
  id: string;
  block_id: string;
  domain: string;
  device_name: string;
  requester_id: string;
  reason: string;
  duration_minutes: number;
  status: string;
  created_at: string;
  review_note: string | null;
  risk_score: number | null;
  risk_category: string | null;
  risk_factors: RiskFactor[] | null;
  decided_by: string | null;
  decision_note: string | null;
  /** The connected source whose block this request is about. */
  integration_id?: string | null;
  /** That source's name, kept after it is removed. Sent to administrators only. */
  source_name?: string | null;
  /** One sentence about the check. Sent to the member who asked, never the raw facts. */
  check?: string;
  /** The stored check. Sent to administrators only. */
  analysis?: {
    id: string;
    facts: { facts?: { id?: string; kind: string; state: string }[] };
    verdict: string | null;
    risk: string | null;
    reasons: { fact: string; text: string }[];
    uncertainty: string | null;
    model_state: string;
  };
}
/** What happened at the provider for a decision. Only `applied` means the provider was changed. */
export type Execution = 'simulated' | 'applied' | 'not_applied' | 'failed';
export interface Lease {
  id: string;
  request_id: string | null;
  integration_id: string | null;
  domain: string;
  device_name: string;
  requester_id: string | null;
  requester_name?: string;
  decided_by_name?: string;
  kind: 'temporary' | 'permanent';
  /** `unconfirmed`: an opening Nyctr could not confirm. Never access; `last_error` says where it stands. */
  status: 'active' | 'unconfirmed' | 'ended';
  ended_reason: string | null;
  execution: Execution;
  owned: boolean;
  scope: string;
  decided_by: string;
  risk_score: number | null;
  created_at: string;
  expires_at: string | null;
  ended_at: string | null;
  last_error: string | null;
  /** Its source was removed, so Nyctr cannot reach the entry; an administrator removes it by hand. */
  source_removed?: boolean;
  /** What ending it did at the source, as a code in `REMOVAL`. Administrators only. */
  removal?: string | null;
  /** For an ended exception: true when its ending left the address closed at the source. Members only. */
  closed?: boolean;
  /** Until when Nyctr reads the source again for an opening it could not confirm. Administrators only. */
  checking_until?: string | null;
}
export interface Suggestion {
  domain: string;
  times: number;
  people: string[];
  last_at: string;
  risk_score: number | null;
  integration_id: string | null;
  scope: string;
}
export type WriteMode = 'simulated' | 'enabled' | 'disabled';
export type FeatureMode = WriteMode | 'none';
/** `shadow` opens nothing: the request waits for a person and its record says the rule would have opened it. */
export type TierMode = 'off' | 'shadow' | 'on';
/** The access rule by kind of block. Only these two kinds can ever be automatic. */
export interface AccessRule {
  enabled: boolean;
  per_day: number;
  daily_total: number;
  /**
   * Off until an administrator turns it on. A site a member named then follows the same rule.
   * Absent on an older saved rule means off.
   */
  allow_statement?: boolean;
  ad_tracker: {
    mode: TierMode;
    max_score: number;
    max_minutes: number;
    /** When set, a check is required. Otherwise a check can only stop an opening. */
    analysis_required: boolean;
  };
  /** Off until an administrator switches it to record only or on. A check is always required. */
  threat_feed: { mode: TierMode; max_minutes: number; min_registered_days: number };
}
export interface GuestRule {
  enabled: boolean;
  hits: number;
  minutes: number;
}
export interface Rules {
  access: AccessRule;
  guest: GuestRule;
  /** How each feature that changes a source would act now. `none`: no connected source offers it. */
  writes: { access: FeatureMode; guests: FeatureMode };
  /** Every connected source with what Nyctr could change there and whether it may. */
  sources: {
    id: string;
    name: string;
    provider: string;
    provider_name: string;
    changes: string[];
    write_mode: FeatureMode;
    /** False until a collection from it has stored something. */
    collected?: boolean;
  }[];
}
/** What any signed-in person may know about the schedule: on or off, how often, and when next. */
export interface ScheduleSummary {
  enabled: boolean;
  interval_seconds: number;
  next_at: string | null;
}
/** The one collection schedule for every source, as an administrator sees it. */
export interface CollectionSchedule extends ScheduleSummary {
  /** Where the value came from: saved in the Console, a deployment value, the product default, or demo. */
  source: 'console' | 'deployment' | 'default' | 'demo';
  /** Minutes an administrator may pick. */
  choices: number[];
}
export interface GuestPass {
  id: string;
  integration_id: string;
  code: string;
  name: string;
  minutes: number;
  guest_limit: number | null;
  data_limit_mb: number | null;
  guest_count: number;
  issued_by: string | null;
  issued_by_name: string;
  execution: Execution;
  created_at: string;
  activated_at: string | null;
  expires_at: string | null;
  ended_at: string | null;
  state: 'unused' | 'in_use' | 'ended';
}
export interface TimelineItem {
  at: string;
  kind: string;
  text: string;
  detail?: string;
  evidence: string;
}
export interface GuestDevice extends GuestStanding {
  id: string;
  name: string;
  integration_id: string;
  mac: string | null;
  ip: string | null;
  connected_at: string | null;
  access_point: { id: string; name: string } | null;
  authorized: boolean;
  /** The name of the kind of source that reported this device. */
  source: string;
  authorization: {
    method: 'pass' | 'console' | 'other' | null;
    authorized_at: string | null;
    expires_at: string | null;
    bytes: number | null;
    seconds: number | null;
    data_limit_mb: number | null;
  } | null;
  observed_at: string;
  pass: { id: string; name: string; evidence: string } | null;
  /** How the device got on: a pass typed into the network's sign-in page, or let on from the console. */
  joined_by: 'pass' | 'administrator' | null;
  risk: { score: number | null; band: RiskBand; factors: RiskFactor[] };
  lookups: { blocked: number; threat: number };
  timeline: TimelineItem[];
}
/** How guests sign in. The network source always serves the page; Nyctr is never in the guest's path. */
export interface GuestPortal {
  /** Names of the kinds of source that run guest Wi-Fi here. Empty when none is connected. */
  served_by: string[];
  nyctr_in_guest_path: false;
  wifi: { name: string; enabled: boolean; captive_portal: boolean; network: string | null }[];
  /** Guest sources whose Wi-Fi names the last collection could not read: nothing is known of those. */
  unread?: string[];
  notice: string;
  nudge: boolean;
}
export interface GuestOverview {
  writes: WriteMode;
  rule: GuestRule;
  portal: GuestPortal;
  sources: {
    id: string;
    name: string;
    provider_name: string;
    passes: WriteMode;
    control: WriteMode;
    collected?: boolean;
  }[];
  passes: GuestPass[];
  devices: GuestDevice[];
  not_collected: string[];
}
export interface AttentionItem {
  kind:
    | 'guest'
    | 'lease'
    | 'request'
    | 'finding'
    | 'source'
    | 'suggestion'
    | 'model'
    | 'presence'
    | 'notice';
  id: string;
  /** For a source that stored only part: open its Edit form, or go to its card. `end` closes a lease. */
  action?: 'edit' | 'card' | 'end';
  severity: 'high' | 'medium' | 'low';
  title: string;
  detail: string;
  at: string | null;
}
export interface AssistantReference {
  ref: string;
  kind: string;
  id: string;
  label: string;
}
export interface AssistantAnswer {
  answer: string;
  references: AssistantReference[];
  provider: 'model' | 'sample';
  model: string;
}
/** The address Nyctr sees for the administrator's own request, and how it was worked out. */
export interface AddressSeen {
  address: string | null;
  /** Where the connection itself came from: the client, or the proxy in front of Nyctr. */
  peer: string | null;
  via_proxy: boolean;
  why:
    | 'peer'
    | 'forwarded'
    | 'no_peer'
    | 'zone'
    | 'missing'
    | 'short'
    | 'hops'
    | 'malformed'
    | 'unlisted';
  /** Which passed-on address was read or refused, counted from the right, out of `entries`. */
  entry: number | null;
  entries: number;
  /** The passed-on address that should be one of the operator's proxies and is not on the list. */
  unlisted: string | null;
  /** The address read is itself on the list of proxies: too few proxies may be counted. */
  address_is_proxy: boolean;
  /** The list of proxies still comes from the variable name that will stop working. */
  old_name: boolean;
  proxy_hops: number;
}
export interface AssistantConfig {
  provider: 'model' | 'sample' | 'off';
  model: string;
}
/** How much a call to the model says about itself to a tracing proxy. */
export type TraceStyle = 'off' | 'standard' | 'proxy' | 'proxy_body';
/** How the model's key is supplied: typed here and saved, a named server secret, the server's own, or none. */
export type ModelKeyChoice = 'stored' | 'reference' | 'server' | 'none';
/** What the server says about the model's key. The key itself never comes back. */
export interface ModelCredential {
  source: ModelKeyChoice;
  saved: boolean;
  saved_at: string | null;
  /** An id; the card says only "you" or "another administrator". */
  saved_by: string | null;
  revision: string | null;
  problem: string | null;
}
/** The model connection in force, as an administrator sees it. The key is never part of it. */
export interface ModelConnection {
  connected: boolean;
  endpoint: string;
  model: string;
  /** The name of the server secret that holds the key; empty when none is named. */
  secret_ref: string;
  /** Where the key comes from: a named secret, the server's own setting, or no key at all. */
  key: 'stored' | 'reference' | 'server' | 'none';
  credential: ModelCredential;
  trace: TraceStyle;
  timeout_seconds: number;
  /** Where the value came from: saved in the Console, the server's settings, or nowhere. */
  source: 'console' | 'deployment' | 'none';
  /** Why a saved connection cannot be used now, in plain words; null when it can. */
  problem: string | null;
  /** False in the demo workspace, where a model cannot be connected. */
  editable: boolean;
  /** Host names the operator allows an endpoint on. */
  hosts: string[];
  styles: TraceStyle[];
  /** The shortest and longest time limit, in seconds. */
  seconds: [number, number];
}
/** What one test of the model found. Nothing the endpoint said is included. */
export interface ModelTest {
  outcome: 'reachable' | 'refused' | 'not_reachable' | 'wrong_shape' | 'too_slow';
  status: number | null;
}
export interface Insight {
  take: string;
  reasoning: string[];
  next_steps: string[];
  confidence: 'low' | 'medium' | 'high';
  provider: 'model' | 'sample';
  model: string;
  created_at: string;
}
export interface Person {
  id: string;
  name: string;
  email: string;
  role: Role;
  active: boolean;
}
export interface DeviceLabel {
  source_id: string;
  name: string;
  model: string | null;
  integration_id: string;
  device_id: string | null;
  linked_at: string | null;
  suggested_device_id: string | null;
}
export interface ThisDevice {
  device_id: string | null;
  name: string | null;
  simulated: boolean;
  /** How it was recognised: an administrator assigned it, or this person signed in on it. */
  how?: 'assigned' | 'signed_in' | null;
  /** Why no device was recognised, as a code and as a sentence to show. */
  reason?: string | null;
  message?: string | null;
}
/** A sign-in on a device: a tie, or a conflict where the device was someone else's. */
export interface PresenceRow {
  id: string;
  kind: 'tie' | 'conflict';
  user_id: string;
  user_name: string;
  device_id: string;
  device_name: string;
  first_at: string;
  last_at: string;
  ended_at: string | null;
  /** Where the request came from. Only an administrator is given it. */
  address?: string | null;
}
/** A member's own ties, or for an administrator every tie and conflict with the setting. */
export interface Presence {
  items: PresenceRow[];
  enabled?: boolean;
  reach_back_hours?: number;
}
export interface AuditEvent {
  id: string;
  created_at: string;
  actor_id: string;
  action: string;
  target_id: string;
  details: Record<string, unknown>;
}
export interface Overview {
  resource_count: number;
  /** Stored inventory per kind, so each count can be named. */
  kind_counts: Record<string, number>;
  /** Stored items per kind that their source left out of its latest read: kept, never counted as present. */
  missing_counts?: Record<string, number>;
  relationship_count: number;
  finding_count: number;
  recent_block_count: number;
  /** The oldest and newest stored blocked lookup: the span the count actually covers. */
  oldest_block_at: string | null;
  newest_block_at: string | null;
  integration_count: number;
  mode: Mode;
}
