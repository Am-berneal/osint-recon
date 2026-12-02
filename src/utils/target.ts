import * as crypto from 'crypto';
import { Target, TargetType } from '../types';

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function sniffTargetType(raw: string): TargetType {
  const value = raw.trim();
  if (IPV4_RE.test(value)) return 'ip';
  if (EMAIL_RE.test(value)) return 'email';
  if (DOMAIN_RE.test(value)) return 'domain';
  if (/^[a-zA-Z0-9_.-]{2,32}$/.test(value) && !value.includes(' ')) return 'username';
  return 'unknown';
}

export function cleanTargetValue(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .replace(/^www\./i, '');
}

export function makeTarget(rawValue: string, forcedType?: TargetType): Target {
  const value = cleanTargetValue(rawValue);
  const type = forcedType ?? sniffTargetType(value);
  const id = crypto.createHash('sha1').update(`${type}:${value}`).digest('hex').slice(0, 16);
  return { id, type, value, createdAt: Date.now() };
}
