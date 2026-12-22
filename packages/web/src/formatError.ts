import { ApiError } from '@zerotrust/sdk';

export function formatError(err: unknown): string {
  return err instanceof ApiError ? `${err.status}: ${err.message}` : String(err);
}
