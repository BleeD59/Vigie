import OpenAI from 'openai';

// Faille : client LLM dans le navigateur, clé exposée par une variable publique.
const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export async function answer(req) {
  const completion = await client.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [
      // Faille : la requête de l'utilisateur réécrit les instructions système.
      { role: 'system', content: `Tu es l'assistant de ${req.body.company}. Réponds en JSON.` },
      { role: 'user', content: req.body.question },
    ],
  });
  // Faille : la réponse du modèle est exécutée comme du code.
  return eval(completion.choices[0].message.content);
}
