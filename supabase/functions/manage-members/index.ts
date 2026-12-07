// manage-members: creates logins and resets passwords for the team.
// Only signed-in fleet admins may call it (checked against public.fleet_members).
// Actions (JSON body):
//   { action: 'create_login', email, password, name } -> { existed: boolean }
//   { action: 'reset_password', email, password }     -> { ok: true }
import { createClient } from 'npm:@supabase/supabase-js@2.45.4';

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, 'Content-Type': 'application/json' } });

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });
  if (req.method !== 'POST') return reply({ error: 'Method not allowed' }, 405);

  const url = Deno.env.get('SUPABASE_URL')!;
  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false } });

  // who is calling?
  const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  const { data: who, error: whoErr } = await admin.auth.getUser(token);
  const callerEmail = who?.user?.email?.toLowerCase();
  if (whoErr || !callerEmail) return reply({ error: 'Please sign in again.' }, 401);
  const { data: me } = await admin.from('fleet_members').select('role').eq('email', callerEmail).maybeSingle();
  if (!me || me.role !== 'admin') return reply({ error: 'Only admins can manage logins.' }, 403);

  let body: { action?: string; email?: string; password?: string; name?: string };
  try { body = await req.json(); } catch { return reply({ error: 'Invalid request.' }, 400); }
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return reply({ error: 'Enter a valid email address.' }, 400);
  if (password.length < 8) return reply({ error: 'The password needs at least 8 characters.' }, 400);

  const { data: existingId, error: lookErr } = await admin.rpc('auth_user_id', { p_email: email });
  if (lookErr) return reply({ error: lookErr.message }, 500);

  if (body.action === 'create_login') {
    if (existingId) return reply({ existed: true });
    const { error } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { name: body.name || null },
    });
    if (error) return reply({ error: error.message }, 400);
    return reply({ existed: false });
  }

  if (body.action === 'reset_password') {
    if (!existingId) return reply({ error: 'This person has no login yet.' }, 404);
    const { error } = await admin.auth.admin.updateUserById(existingId as string, { password });
    if (error) return reply({ error: error.message }, 400);
    await admin.from('audit_log').insert({
      table_name: 'fleet_members', row_id: email, action: 'reset_password', changed_by: callerEmail,
      new_data: { email },
    });
    return reply({ ok: true });
  }

  return reply({ error: 'Unknown action.' }, 400);
});
