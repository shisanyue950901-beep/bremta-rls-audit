'use strict';
/*
 * expr.js — classify and clean policy expressions (USING / WITH CHECK).
 *
 * Expressions arrive from the ddl lexer view: string literals are
 * blanked, so comparisons against literals show as `= ` — none of the
 * checks below depend on literal contents.
 */

const { stripOuterParens, splitTopLevel } = require('./lexer');

function normalize(e) {
  return String(e == null ? '' : e).toLowerCase().replace(/\s+/g, ' ').trim();
}

/* Whole expression is effectively "always true". */
function isConstTrue(e) {
  if (e == null) return false;
  let s = stripOuterParens(normalize(e));
  s = stripOuterParens(s.replace(/::\s*(boolean|bool)\b/g, '').trim());
  if (s === 'true') return true;
  const numEq = s.match(/^(\d+)\s*=\s*(\d+)$/);
  if (numEq && numEq[1] === numEq[2]) return true; // 1=1 and friends
  if (/^auth\.uid\s*\(\s*\)\s+is\s+not\s+null$/.test(s)) return true;
  const ors = splitTopLevel(s, 'or');
  if (ors.length > 1) return ors.some(isConstTrue);
  return false;
}

const NULL_UID_RE = /(^|\bor\b|\()\s*\(?\s*auth\.uid\s*\(\s*\)\s+is\s+null\b/;

/* Expression carries an `auth.uid() IS NULL` branch (anonymous access). */
function hasNullUidBranch(e) {
  if (e == null) return false;
  return NULL_UID_RE.test(normalize(e));
}

/* Expression is `something OR true` — the real check is dead code. */
function hasOrTrue(e) {
  if (e == null) return false;
  const s = stripOuterParens(normalize(e));
  const ors = splitTopLevel(s, 'or');
  return ors.length > 1 && ors.some((p) => isConstTrue(p));
}

function classify(e) {
  return {
    constTrue: isConstTrue(e),
    orTrue: hasOrTrue(e),
    nullUid: hasNullUidBranch(e),
  };
}

/*
 * Remove the branches that make an expression wide open: constant-true
 * OR branches and `auth.uid() IS NULL` OR branches. Returns the cleaned
 * expression in its original casing, or null when nothing survives.
 */
function cleanExpr(e) {
  if (e == null) return null;
  const original = String(e).replace(/\s+/g, ' ').trim();
  const parts = splitTopLevel(stripOuterParens(original), 'or');
  if (parts.length === 1) {
    const p = parts[0];
    if (isConstTrue(p) || hasNullUidBranch(p)) return null;
    return p.trim();
  }
  const kept = parts.filter((p) => !isConstTrue(p) && !hasNullUidBranch(p));
  if (!kept.length) return null;
  return kept.map((p) => p.trim()).join(' or ');
}

module.exports = { normalize, isConstTrue, hasNullUidBranch, hasOrTrue, classify, cleanExpr };
