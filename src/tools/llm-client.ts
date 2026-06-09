import { LLMConfig } from '../types';

interface LLMResponse {
  content: string;
  model: string;
  usage?: {
    input_tokens: number;
    output_tokens: number;
  };
}

interface LLMRequest {
  prompt: string;
  system?: string;
  temperature?: number;
  maxTokens?: number;
}

export class LLMClient {
  private apiKey: string;
  private model: string;
  private maxTokens: number;
  private temperature: number;
  private maxRetries: number;

  constructor(config: LLMConfig = {}) {
    this.apiKey = config.api_key || process.env.ANTHROPIC_API_KEY || '';
    this.model = config.model || 'claude-sonnet-4-20250514';
    this.maxTokens = config.max_tokens || 4096;
    this.temperature = config.temperature ?? 0.1;
    this.maxRetries = config.max_retries ?? 2;
  }

  private async callWithRetry(request: LLMRequest, retryCount = 0): Promise<LLMResponse> {
    try {
      return await this.callAPI(request);
    } catch (err) {
      if (retryCount < this.maxRetries) {
        const delay = Math.pow(2, retryCount) * 1000;
        await new Promise((r) => setTimeout(r, delay));
        return this.callWithRetry(request, retryCount + 1);
      }
      throw err;
    }
  }

  private async callAPI(request: LLMRequest): Promise<LLMResponse> {
    if (!this.apiKey) {
      throw new Error('ANTHROPIC_API_KEY not configured. Set it in .env or pass via LLMConfig.');
    }

    const messages: { role: string; content: string }[] = [];
    if (request.system) {
      messages.push({ role: 'system', content: request.system });
    }
    messages.push({ role: 'user', content: request.prompt });

    const response = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': this.apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: this.model,
        max_tokens: request.maxTokens || this.maxTokens,
        temperature: request.temperature ?? this.temperature,
        messages,
      }),
    });

    if (!response.ok) {
      const errorBody = await response.text();
      throw new Error(`Anthropic API error (${response.status}): ${errorBody}`);
    }

    const data = await response.json() as {
      content: Array<{ type: string; text: string }>;
      model: string;
      usage: { input_tokens: number; output_tokens: number };
    };

    const textContent = data.content
      .filter((c) => c.type === 'text')
      .map((c) => c.text)
      .join('');

    return {
      content: textContent,
      model: data.model,
      usage: data.usage,
    };
  }

  async complete(prompt: string, options?: { temperature?: number; maxTokens?: number }): Promise<string> {
    const response = await this.callWithRetry({
      prompt,
      temperature: options?.temperature,
      maxTokens: options?.maxTokens,
    });
    return response.content;
  }

  async analyzeWithContext(
    systemPrompt: string,
    userPrompt: string,
    options?: { temperature?: number; maxTokens?: number },
  ): Promise<string> {
    const response = await this.callWithRetry({
      prompt: userPrompt,
      system: systemPrompt,
      temperature: options?.temperature,
      maxTokens: options?.maxTokens,
    });
    return response.content;
  }

  isConfigured(): boolean {
    return !!this.apiKey;
  }
}
