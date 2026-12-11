import { createClient } from '@supabase/supabase-js';

// Faille : clé service_role exposée au navigateur.
const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY
);

export function Answer({ html }) {
  // Faille : réponse du LLM injectée sans assainissement.
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function AdminButton() {
  // Faille : autorisation décidée côté client.
  if (localStorage.getItem('isAdmin') === 'true') {
    return <button onClick={() => supabase.from('invoices').delete()}>Purger</button>;
  }
  return null;
}
