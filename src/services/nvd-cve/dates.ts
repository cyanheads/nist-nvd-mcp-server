/**
 * @fileoverview Date parsing and window limits shared by NVD ingestion and search.
 * @module services/nvd-cve/dates
 */
/** NVD rejects a date range longer than this on every axis; exactly 120 days passes. */
export const MAX_WINDOW_DAYS = 120;

/** Duration of a UTC day in milliseconds. */
export const DAY_MS = 86_400_000;

/** NVD's widest offset: `+18:00` answers 200 and `+18:01` a 404; the negative side mirrors it. */
const MAX_OFFSET_MINUTES = 18 * 60;

/**
 * The date-time forms NVD answers, measured against the live API: a four-digit or signed six-digit
 * year, `T`, hours and minutes, optional seconds with an optional fraction of at most nine digits,
 * then an optional `Z` or `±hh:mm` offset of at most {@link MAX_OFFSET_MINUTES}, `T` and `Z` in
 * either case. NVD answers a date alone, a space separator, a colonless offset, a fraction past
 * nanoseconds, and every non-ISO shape with a 404.
 */
const DATE_TIME =
  /^([+-]\d{6}|\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(?:Z|([+-])(\d{2}):(\d{2}))?$/i;

/** UTC epoch milliseconds, or undefined for an invalid NVD timestamp. */
export function parseDateTime(value: string): number | undefined {
  const match = DATE_TIME.exec(value);
  if (!match) return;
  const [
    ,
    year = '',
    month = '',
    day = '',
    hour = '',
    minute = '',
    second = '0',
    fraction = '',
    sign,
    offsetHour = '0',
    offsetMinute = '0',
  ] = match;
  // ECMAScript and ISO 8601 both refuse a negative year zero.
  if (year === '-000000') return;
  if (Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59) return;
  const offsetMinutes = Number(offsetHour) * 60 + Number(offsetMinute);
  if (Number(offsetMinute) > 59 || offsetMinutes > MAX_OFFSET_MINUTES) return;

  const date = new Date(0);
  date.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
  // A day the month lacks (February 30) rolls into the next month; NVD rejects it.
  if (date.getUTCMonth() !== Number(month) - 1 || date.getUTCDate() !== Number(day)) return;
  // Truncated to whole milliseconds, as `Date` truncates a longer fraction.
  const millis = Number(fraction.slice(0, 3).padEnd(3, '0'));
  date.setUTCHours(Number(hour), Number(minute), Number(second), millis);

  const offsetMs = offsetMinutes * 60_000;
  return date.getTime() + (sign === '-' ? offsetMs : -offsetMs);
}
