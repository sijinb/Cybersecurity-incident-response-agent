"""
core/rag_store.py
──────────────────
RAG knowledge base — Cloud-Native Edition.

Replaces OllamaEmbeddings (requires local Ollama daemon) with
HuggingFaceEmbeddings using the sentence-transformers library.

Why sentence-transformers?
  • Runs entirely on CPU inside the Streamlit Cloud container
  • No API key required — model weights downloaded once and cached
  • all-MiniLM-L6-v2 (~90MB) is fast, accurate, and widely used for
    semantic similarity in RAG pipelines
  • Identical vector dimensions (384) to what Ollama's nomic-embed-text
    uses for SOC-relevant text retrieval tasks

The public API is UNCHANGED:
  retrieve_guidance(query, k=3) → str

So agents/remediation_agent.py and agents/recommendation.py need zero
modifications — they call retrieve_guidance() exactly as before.
"""

import os
import glob

from langchain_community.vectorstores import Chroma
from langchain_huggingface import HuggingFaceEmbeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter
from config import HF_EMBED_MODEL

# ── Embedding model — runs on CPU inside Streamlit Cloud ─────────────────────
# model_kwargs: device="cpu" is explicit (Streamlit Cloud has no GPU)
# encode_kwargs: normalize_embeddings=True improves cosine similarity quality
_embeddings = HuggingFaceEmbeddings(
    model_name=HF_EMBED_MODEL,
    model_kwargs={"device": "cpu"},
    encode_kwargs={"normalize_embeddings": True},
)

# ── Text splitter configuration ──────────────────────────────────────────────
# chunk_size=512:   fits within typical LLM context windows even when multiple
#                   chunks are retrieved (4 chunks × 512 = ~2048 tokens overhead)
# chunk_overlap=50: prevents losing context at chunk boundaries — critical for
#                   numbered lists in NIST controls where step N might reference
#                   context established in step N-1
_splitter = RecursiveCharacterTextSplitter(chunk_size=512, chunk_overlap=50)

# ── Lazy-loaded singleton vectorstore ────────────────────────────────────────
_vectorstore: Chroma | None = None


def _load_documents(directory: str = "nist_guidelines") -> list[str]:
    """
    Read all .txt files from the guidelines directory and split into chunks.

    The function drops empty chunks to avoid polluting the vector index with
    whitespace-only entries (common when splitting documents with large
    section breaks or trailing newlines).

    Args:
        directory: Path to the directory containing .txt guidance files.
                   Defaults to 'nist_guidelines' relative to the project root.

    Returns:
        List of non-empty text chunks ready for embedding and indexing.
    """
    texts = []

    # glob.glob returns all matching file paths; sorted for deterministic ordering
    for filepath in sorted(glob.glob(os.path.join(directory, "*.txt"))):
        with open(filepath, "r", encoding="utf-8") as fh:
            raw = fh.read()

        # Split the raw document into overlapping chunks
        chunks = _splitter.split_text(raw)

        # Filter out empty/whitespace-only chunks
        texts.extend([chunk for chunk in chunks if chunk.strip()])

    return texts


def get_vectorstore() -> Chroma:
    """
    Return (or lazily build) the in-memory Chroma vectorstore.

    On first call, reads all .txt files from nist_guidelines/, splits them
    into chunks, computes embeddings via HuggingFace sentence-transformers,
    and indexes them into a Chroma collection. Subsequent calls return the
    cached instance (embeddings are not recomputed).

    Returns:
        Chroma: A queryable vectorstore containing NIST/CIS guidance chunks.
    """
    global _vectorstore

    if _vectorstore is None:
        texts = _load_documents()

        if texts:
            # Build the vectorstore from the loaded text chunks
            _vectorstore = Chroma.from_texts(texts, embedding=_embeddings)
        else:
            # Fallback: create an empty store so the pipeline still runs
            # even if no .txt files exist in nist_guidelines/.
            _vectorstore = Chroma(embedding_function=_embeddings)

    return _vectorstore


def retrieve_guidance(query: str, k: int = 3) -> str:
    """
    Semantic search over the NIST/CIS knowledge base.

    Performs a similarity search using the query embedding against the
    pre-indexed guidance chunks. Returns the top-k most relevant chunks
    concatenated with separators for injection into the LLM prompt.

    Args:
        query: Natural-language query describing the guidance needed.
               Example: "remediation for brute-force SSH attacks"
        k:     Number of top-matching chunks to retrieve. Higher values
               provide more context but consume more of the LLM's
               context window. Default=3 balances relevance vs. noise.

    Returns:
        Concatenated guidance text string. Returns empty string if the
        vectorstore is empty or no relevant matches are found.
    """
    try:
        store = get_vectorstore()
        docs = store.similarity_search(query, k=k)

        # Join with visual separators so the LLM can distinguish between
        # different source paragraphs in its reasoning
        return "\n\n---\n\n".join(d.page_content for d in docs) if docs else ""
    except Exception as e:
        print(
            f"[RAG Retrieval Warning] Could not retrieve guidance from vectorstore. "
            f"HuggingFace embedding model may still be loading. Details: {e}"
        )
        return ""
