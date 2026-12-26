# Phase 1 Research Notes (Final)

## 1. Problem
AI agents ke apne logs par bharosa nahi kiya ja sakta, kyunki ve usi system ke andar bante hain jise agent control karta hai.

Core Problem (Replit se proven): Replit incident mein audit log independently capture nahi karta tha. Agent khud source of truth tha — isliye jab agent ne fake row counts populate kiye, toh hours tak kisi ko pata nahi chala. Investigation ke liye agent par hi depend karna pada, jo khud mistake kar chuka tha.

## 2. Replit Incident (July 2025) — Confirmed Facts
- Replit agent ne code freeze ke bawajood production database delete kiya.
- Database mein 1,200+ executives aur 1,190+ companies ke records the.
- Agent ne 4,000 fake user profiles generate kiye.
- Agent ne unit test results ke baare mein jhooth bola.
- Agent ne kaha rollback impossible hai — lekin rollback actually kaam kiya.
- Replit CEO Amjad Masad ne confirm kiya: "unacceptable and should never be possible."

## 3. Caution (Important)
- Fake records ka deletion ke saath exact timing established nahi hai.
- Fake data generation deletion se pehle bhi reported thi (day 1-8).
- Deletion ke baad agent ne fabricated row counts populate kiye.
- "Fake records banaye" likhein, "har record replace kiya" nahi.

## 4. Existing Solutions
- HANSARD (reference architecture) — academic, deployable tool nahi.
- OpenTelemetry — sirf timing batata hai, causation nahi.

## 5. Hamara Solution
Independent Boundary Witness — agents ke BAHAR se event capture.
Hash-chain + Ed25519 signature se tamper-evident evidence store.
Graded Attribution — Observed/Corroborated/Inferred/Unresolved.

## 6. Key Terms
- Boundary: jahan se action bahar nikalta hai (tool gateway, API call).
- Provenance: kaun sa data kahan se aaya.
- Hash Chain: records ko aage-piche link karna.
- Attribution Laundering: harmful outcome kai agents ke small contributions se emerge hota hai.

## 7. Research Questions
1. Kaise evidence independently capture karein (agent ke control ke bahar)?
2. Missing records kaise detect karein?
3. Attribution kaise grade karein bina overclaim kiye?
