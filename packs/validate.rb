#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline structure check of the semgrep rules of every pack and of their test files
# (design record section 36.2). Same checks as analysers/semgrep/validate.rb, with the pack id
# namespace css.pack.<pack-id>.<name>. It also checks that every rule id a pack.toml names exists
# (in the pack or in analysers/semgrep) and that every pack rule is named by a check.
# It also refuses a NOTICE.md with a placeholder. It cannot replace `semgrep --test`. The manifest
# itself is parsed and checked by the Rust loader (crates/core/src/packs, test
# crates/core/tests/packs.rs; ruby has no TOML parser in its standard library).
# Usage: ruby packs/validate.rb   (standard library only)

require 'yaml'

ROOT = __dir__
SEVERITIES = %w[ERROR WARNING INFO].freeze
LANGS = %w[javascript typescript go].freeze
MATCHERS = %w[pattern patterns pattern-either pattern-regex].freeze
PATTERN_KEYS = %w[pattern patterns pattern-either pattern-not pattern-inside pattern-not-inside
                  pattern-regex pattern-not-regex metavariable-regex metavariable-pattern
                  focus-metavariable].freeze
RULE_FILES = { 'js-ts.yaml' => 'js-ts.ts', 'go.yaml' => 'go.go' }.freeze

$errors = []
def fail_rule(id, msg) = $errors << "#{id}: #{msg}"

def check_pattern(id, node)
  return fail_rule(id, 'pattern node must be a mapping') unless node.is_a?(Hash)

  node.each do |k, v|
    fail_rule(id, "unknown pattern key #{k}") unless PATTERN_KEYS.include?(k)
    case k
    when 'patterns', 'pattern-either'
      fail_rule(id, "#{k} must be a list") unless v.is_a?(Array) && !v.empty?
      Array(v).each { |n| check_pattern(id, n) }
    when 'metavariable-regex'
      begin
        Regexp.new(v['regex'].to_s.sub(/\A\(\?i\)/, ''))
      rescue RegexpError => e
        fail_rule(id, "bad regex: #{e.message}")
      end
      fail_rule(id, 'metavariable must start with $') unless v['metavariable'].to_s.start_with?('$')
    else
      fail_rule(id, "#{k} must be a non-empty string") unless v.is_a?(String) && !v.strip.empty?
    end
  end
end

base_ids = RULE_FILES.keys.flat_map do |f|
  doc = YAML.safe_load_file(File.join(ROOT, '..', 'analysers', 'semgrep', f))
  doc['rules'].map { |r| r['id'] }
end

all_pack_rules = 0
packs = Dir.children(ROOT).select { |d| File.directory?(File.join(ROOT, d)) }.sort
packs.each do |pack|
  dir = File.join(ROOT, pack)
  manifest = File.join(dir, 'pack.toml')
  next $errors << "#{pack}: pack.toml missing" unless File.exist?(manifest)

  notice_path = File.join(dir, 'NOTICE.md')
  if File.exist?(notice_path)
    notice = File.read(notice_path)
    # A placeholder such as "<copyright line ...>", "TODO" or "TBD" must never be published.
    if notice.match?(/<[^>\n]*(copy|placeholder|copyright|fill in)[^>\n]*/i) || notice.match?(/\b(TODO|TBD|FIXME)\b/)
      $errors << "#{pack}: NOTICE.md still holds a placeholder"
    end
    # A pack that names claude-red must carry its copyright line, copied from its LICENSE.
    if notice.include?('claude-red') && !notice.match?(/^\s*Copyright \(c\) \d{4}(-\d{4})? \S/)
      $errors << "#{pack}: NOTICE.md names claude-red but has no copyright line"
    end
  else
    $errors << "#{pack}: NOTICE.md missing"
  end
  own_ids = []
  RULE_FILES.each do |yaml_name, test_name|
    path = File.join(dir, 'rules', yaml_name)
    next unless File.exist?(path)

    doc = YAML.safe_load_file(path)
    rules = doc.is_a?(Hash) ? doc['rules'] : nil
    next $errors << "#{pack}/#{yaml_name}: no rules list" unless rules.is_a?(Array) && !rules.empty?

    test_path = File.join(dir, 'rules', test_name)
    next $errors << "#{pack}/#{test_name}: test file missing" unless File.exist?(test_path)

    annotations = File.read(test_path)
                      .scan(%r{(?://|#)\s*(ruleid|ok):\s*([\w.-]+(?:\s*,\s*[\w.-]+)*)})
                      .flat_map { |kind, list| list.split(/\s*,\s*/).map { |rid| [kind, rid] } }
    rules.each do |r|
      id = r['id'].to_s
      fail_rule(id, "id must be css.pack.#{pack}.<kebab-name>") unless id.match?(/\Acss\.pack\.#{Regexp.escape(pack)}\.[a-z0-9]+(-[a-z0-9]+)*\z/)
      fail_rule(id, 'duplicate id') if own_ids.include?(id)
      own_ids << id
      langs = Array(r['languages'])
      fail_rule(id, 'languages missing or unknown') if langs.empty? || !(langs - LANGS).empty?
      fail_rule(id, 'bad severity') unless SEVERITIES.include?(r['severity'])
      fail_rule(id, 'message missing') unless r['message'].is_a?(String) && r['message'].length > 20
      cwe = r.dig('metadata', 'cwe')
      fail_rule(id, 'metadata.cwe must list CWE-n ids') unless cwe.is_a?(Array) && !cwe.empty? && cwe.all? { |c| c.to_s.match?(/\ACWE-\d+\z/) }
      if r['mode'] == 'taint'
        %w[pattern-sources pattern-sinks].each do |k|
          fail_rule(id, "#{k} missing") unless r[k].is_a?(Array) && !r[k].empty?
          Array(r[k]).each { |n| check_pattern(id, n) }
        end
        Array(r['pattern-sanitizers']).each { |n| check_pattern(id, n) }
      else
        present = MATCHERS & r.keys
        fail_rule(id, "need exactly one of #{MATCHERS.join(', ')}") unless present.size == 1
        check_pattern(id, r.slice(*present))
      end
      pos = annotations.count { |kind, rid| kind == 'ruleid' && rid == id }
      neg = annotations.count { |kind, rid| kind == 'ok' && rid == id }
      fail_rule(id, "needs a ruleid and an ok test case in #{test_name} (found #{pos}/#{neg})") if pos.zero? || neg.zero?
    end
    unknown = annotations.map(&:last).uniq - rules.map { |r| r['id'] }
    $errors << "#{pack}/#{test_name}: annotations for unknown rules #{unknown.join(', ')}" unless unknown.empty?
    $errors << "#{pack}/#{yaml_name}: mentions the Semgrep registry" if File.read(path).match?(%r{semgrep\.dev|p/default|r2c})
  end
  all_pack_rules += own_ids.size

  # Rule ids named by checks (a plain text scan of the `rules = [...]` lines).
  named = File.read(manifest).scan(/^rules\s*=\s*\[(.*)\]/).flat_map { |m| m[0].scan(/"([^"]+)"/).flatten }
  (named - own_ids - base_ids).each { |id| $errors << "#{pack}: check names unknown rule #{id}" }
  named.select { |id| id.start_with?('css.pack.') && !id.start_with?("css.pack.#{pack}.") }
       .each { |id| $errors << "#{pack}: check names a rule of another pack: #{id}" }
  (own_ids - named).each { |id| $errors << "#{pack}: rule #{id} is not named by any check" }
end

if $errors.empty?
  puts "ok: #{packs.size} pack(s), #{all_pack_rules} pack rules"
else
  warn $errors
  exit 1
end
