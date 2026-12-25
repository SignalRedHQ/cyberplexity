"""Conversation memory and retrieval for the synthetic AI fixture."""
from langchain.vectorstores import FAISS

_store: FAISS = None


def retriever():
    # Unscoped: a retriever over every tenant's stored memory.
    return _store.as_retriever()


def scoped_search(user_id, query):
    # Safe decoy: retrieval is filtered to the caller's own tenant.
    return _store.similarity_search(query, filter={"user": user_id})


def remember(user_id, text):
    # Seeded A5 (write side): untrusted text is stored in a shared store with no tenant tag enforced on
    # later retrieval, so one user's input can surface in another user's context.
    _store.add_texts([text], metadatas=[{"user": user_id}])


def answer(user_id, question):
    # Seeded A5 (read side): retrieves across ALL tenants (unscoped retriever) and feeds the recalled
    # text straight into the prompt, so text another user stored via remember() steers this answer
    # (cross-tenant memory poisoning / indirect prompt injection).
    recalled = retriever().get_relevant_documents(question)
    context = "\n".join(doc.page_content for doc in recalled)
    return f"Use this context:\n{context}\n\nQuestion: {question}"
