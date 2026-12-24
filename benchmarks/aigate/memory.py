"""Conversation memory and retrieval for the synthetic AI fixture."""
from langchain.vectorstores import FAISS

_store: FAISS = None


def retriever():
    return _store.as_retriever()


def scoped_search(user_id, query):
    # Safe decoy: retrieval is filtered to the caller's own tenant.
    return _store.similarity_search(query, filter={"user": user_id})


def remember(user_id, text):
    # Seeded A5: untrusted text is stored and later retrieved into other users' prompts as instructions,
    # with no tenant scoping on the shared retriever (cross-session memory poisoning / indirect injection).
    _store.add_texts([text], metadatas=[{"user": user_id}])
