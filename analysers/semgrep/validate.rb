#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline structural check of our semgrep rules and their tests. It cannot replace
# `semgrep --test` (which needs the semgrep engine image); it catches YAML errors, unknown
# keys, missing fields, bad regexes, duplicate ids and rules without positive and negative
# test cases. Usage: ruby validate.rb   (from any directory; only the standard library).

require 'yaml'

DIR = __dir__
SEVERITIES = %w[ERROR WARNING INFO].freeze
LANGS = %w[javascript typescript go yaml].freeze
MATCHERS = %w[pattern patterns pattern-either pattern-regex].freeze
PATTERN_KEYS = %w[pattern patterns pattern-either pattern-not pattern-inside pattern-not-inside
                  pattern-regex pattern-not-regex metavariable-regex metavariable-pattern
                  focus-metavariable].freeze
SOURCES = { 'js-ts.yaml' => 'js-ts.tsx', 'go.yaml' => 'go.go',
            'compose.yaml' => 'compose.test.yaml' }.freeze

$errors = []
def fail_rule(id, msg) = $errors << "#{id}: #{msg}"

def check_pattern(id, node)
  case node
  when Hash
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
  else
    fail_rule(id, 'pattern node must be a mapping')
  end
end

ids = []
SOURCES.each do |yaml_name, test_name|
  path = File.join(DIR, yaml_name)
  doc = YAML.safe_load_file(path)
  rules = doc.is_a?(Hash) ? doc['rules'] : nil
  abort "#{yaml_name}: no rules list" unless rules.is_a?(Array) && !rules.empty?
  test_text = File.read(File.join(DIR, test_name))
  # `ruleid: a, b` names several rules for the next line (semgrep's own annotation syntax).
  annotations = test_text.scan(%r{(?://|#)\s*(ruleid|ok):\s*([\w.-]+(?:\s*,\s*[\w.-]+)*)})
                         .flat_map { |kind, list| list.split(/\s*,\s*/).map { |rid| [kind, rid] } }
  rules.each do |r|
    id = r['id'].to_s
    fail_rule(id, 'id must be css.<js|go|compose>.<kebab-name>') unless id.match?(/\Acss\.(js|go|compose)\.[a-z0-9]+(-[a-z0-9]+)*\z/)
    fail_rule(id, 'duplicate id') if ids.include?(id)
    ids << id
    langs = Array(r['languages'])
    fail_rule(id, 'languages missing or unknown') if langs.empty? || !(langs - LANGS).empty?
    fail_rule(id, 'bad severity') unless SEVERITIES.include?(r['severity'])
    fail_rule(id, 'message missing') unless r['message'].is_a?(String) && r['message'].length > 20
    cwe = r.dig('metadata', 'cwe')
    fail_rule(id, 'metadata.cwe must list CWE-n ids') unless cwe.is_a?(Array) && cwe.all? { |c| c.to_s.match?(/\ACWE-\d+\z/) }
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
  $errors << "#{test_name}: annotations for unknown rules #{unknown.join(', ')}" unless unknown.empty?
  $errors << "#{yaml_name}: mentions the Semgrep registry" if File.read(path).match?(%r{semgrep\.dev|p/default|r2c})
end

if $errors.empty?
  puts "ok: #{ids.size} rules, #{SOURCES.size} rule files"
else
  warn $errors
  exit 1
end
