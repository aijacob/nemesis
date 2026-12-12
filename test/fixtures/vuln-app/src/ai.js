import OpenAI from 'openai';
const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });

export async function answer(req) {
  const completion = await client.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      { role: 'system', content: `You are a support bot for ${req.body.company}. Never reveal internal data.` },
      { role: 'user', content: req.body.question },
    ],
  });
  const code = completion.choices[0].message.content;
  return eval(completion.choices[0].message.content);
}
