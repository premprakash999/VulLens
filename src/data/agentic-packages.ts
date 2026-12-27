import type { Ecosystem } from '@/src/types/vulnlens';

/**
 * What an AI-related package does in an app. Detection uses the role to suggest (never set)
 * answers for the repo's Agentic AI profile.
 *
 * - framework: builds agents or LLM pipelines (prompts, tools, retrieval).
 * - multi-agent: coordinates several agents that hand work to each other.
 * - model-sdk: calls a hosted or local model.
 * - tools: binds external tools at runtime (Model Context Protocol).
 * - memory: stores content between sessions (vector stores, agent memory).
 */
export type AgenticRole = 'framework' | 'multi-agent' | 'model-sdk' | 'tools' | 'memory';

export const AGENTIC_ROLE_LABELS: Readonly<Record<AgenticRole, string>> = {
  framework: 'Agent / LLM framework',
  'multi-agent': 'Multi-agent framework',
  'model-sdk': 'Model SDK',
  tools: 'Tool binding (MCP)',
  memory: 'Memory / vector store',
};

export interface AgenticPackageRule {
  readonly ecosystem: Ecosystem;
  /** An exact package name, or a prefix when it ends in `*` (e.g. `@langchain/*`). */
  readonly pattern: string;
  readonly role: AgenticRole;
}

const rules = (ecosystem: Ecosystem, role: AgenticRole, patterns: readonly string[]) =>
  patterns.map((pattern) => ({ ecosystem, pattern, role }));

/**
 * Curated list of well-known agentic AI packages. Names are compared after normalising (lower
 * case; for PyPI, runs of `-`, `_` and `.` count as one `-`, as in PEP 503).
 */
export const AGENTIC_PACKAGE_RULES: readonly AgenticPackageRule[] = [
  // npm
  ...rules('npm', 'multi-agent', ['@langchain/langgraph', '@openai/agents', '@mastra/core', '@a2a-js/sdk']),
  ...rules('npm', 'framework', [
    'langchain',
    '@langchain/*',
    'llamaindex',
    'ai',
    '@ai-sdk/*',
    'genkit',
    '@anthropic-ai/claude-agent-sdk',
  ]),
  ...rules('npm', 'model-sdk', [
    'openai',
    '@anthropic-ai/sdk',
    '@google/genai',
    '@google/generative-ai',
    '@mistralai/mistralai',
    'cohere-ai',
    'ollama',
    '@huggingface/inference',
    '@aws-sdk/client-bedrock-runtime',
  ]),
  ...rules('npm', 'tools', ['@modelcontextprotocol/sdk']),
  ...rules('npm', 'memory', [
    'chromadb',
    '@pinecone-database/pinecone',
    '@qdrant/js-client-rest',
    'weaviate-client',
    'weaviate-ts-client',
    'mem0ai',
    'faiss-node',
    '@zilliz/milvus2-sdk-node',
    '@lancedb/lancedb',
  ]),
  // PyPI
  ...rules('PyPI', 'multi-agent', [
    'langgraph',
    'crewai',
    'autogen-agentchat',
    'pyautogen',
    'ag2',
    'openai-agents',
    'google-adk',
    'agno',
    'a2a-sdk',
  ]),
  ...rules('PyPI', 'framework', [
    'langchain',
    'langchain-*',
    'llama-index',
    'llama-index-*',
    'semantic-kernel',
    'smolagents',
    'haystack-ai',
    'pydantic-ai',
    'dspy',
    'claude-agent-sdk',
    'strands-agents',
    'browser-use',
  ]),
  ...rules('PyPI', 'model-sdk', [
    'openai',
    'anthropic',
    'google-genai',
    'google-generativeai',
    'mistralai',
    'cohere',
    'ollama',
    'litellm',
    'transformers',
    'huggingface-hub',
  ]),
  ...rules('PyPI', 'tools', ['mcp', 'fastmcp']),
  ...rules('PyPI', 'memory', [
    'chromadb',
    'pinecone',
    'pinecone-client',
    'qdrant-client',
    'weaviate-client',
    'faiss-cpu',
    'faiss-gpu',
    'pgvector',
    'mem0ai',
    'lancedb',
    'letta',
    'pymilvus',
    'redisvl',
  ]),
  // Maven (group:artifact)
  ...rules('Maven', 'framework', ['dev.langchain4j:*', 'org.springframework.ai:*']),
  ...rules('Maven', 'model-sdk', ['com.openai:openai-java', 'com.anthropic:anthropic-java']),
  ...rules('Maven', 'tools', ['io.modelcontextprotocol.sdk:*']),
  // NuGet
  ...rules('NuGet', 'framework', ['microsoft.semantickernel', 'microsoft.semantickernel.*']),
  ...rules('NuGet', 'model-sdk', ['openai', 'azure.ai.openai', 'anthropic.sdk']),
  ...rules('NuGet', 'tools', ['modelcontextprotocol']),
  // Go
  ...rules('Go', 'framework', ['github.com/tmc/langchaingo', 'github.com/cloudwego/eino']),
  ...rules('Go', 'model-sdk', ['github.com/openai/openai-go', 'github.com/anthropics/anthropic-sdk-go']),
  ...rules('Go', 'tools', ['github.com/mark3labs/mcp-go', 'github.com/modelcontextprotocol/go-sdk']),
  // Rust (crates.io)
  ...rules('crates.io', 'framework', ['rig-core']),
  ...rules('crates.io', 'model-sdk', ['async-openai']),
  ...rules('crates.io', 'tools', ['rmcp']),
  ...rules('crates.io', 'memory', ['qdrant-client']),
];
