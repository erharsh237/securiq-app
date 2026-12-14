import { createClient, type SupabaseClient } from '@supabase/supabase-js';

const supabaseUrl = process.env.SUPABASE_URL || '';
const supabaseServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY || '';

export function isSupabaseConfigured(): boolean {
  return Boolean(supabaseUrl && supabaseServiceKey);
}

let adminClient: SupabaseClient | null = null;

/**
 * Server-side Supabase client using Service Role Key.
 * All queries MUST still explicitly scope by verified org_id from auth middleware.
 */
export function getSupabaseAdmin(): SupabaseClient {
  if (!isSupabaseConfigured()) {
    throw new Error('Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.');
  }
  if (!adminClient) {
    adminClient = createClient(supabaseUrl, supabaseServiceKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
  }
  return adminClient;
}

/**
 * Verifies a frontend-supplied Supabase JWT access token on the server.
 */
export async function verifySupabaseJwt(token: string) {
  const key = supabaseAnonKey || supabaseServiceKey;
  if (!supabaseUrl || !key) {
    throw new Error('Supabase auth verification is not configured.');
  }
  const client = createClient(supabaseUrl, key, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data, error } = await client.auth.getUser(token);
  if (error || !data?.user) {
    return null;
  }
  return data.user;
}
