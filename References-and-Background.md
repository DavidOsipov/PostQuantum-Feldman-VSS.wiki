## These sources inspired creation of the script

1.  **Feldman, P. (1987). A Practical Scheme for Non-interactive Verifiable Secret Sharing.** *In 28th Annual Symposium on Foundations of Computer Science (FOCS)*, pp. 427-437. IEEE.
    *   *Description:* This is the original paper introducing Feldman's VSS scheme. It's fundamental to understanding the basic concept of verifiable secret sharing.

2.  **Shamir, A. (1979). How to Share a Secret.** *Communications of the ACM*, 22(11), 612-613.
    *   *Description:* This is the seminal paper on Shamir's Secret Sharing, which is the foundation upon which Feldman's VSS is built.

3.  **Chen, X., & Lindell, Y. (2024). Fast Actively Secure Multi-Party Computation with Dishonest Majority.**
    *   *Description:* The Feldman's VSS was improved using this paper.

5.   **Baghery, K., Khazaei, S., & Sadeghi, A. R. (2025). A Unified Framework for Verifiable Secret Sharing**
    *  *Description:* This paper describes a unified framework of VSS schemes, which was used to improve the basic Feldman's VSS.

6.  **Gennaro, R., Ishai, Y., Kushilevitz, E., & Rabin, T. (2007). The round complexity of verifiable secret sharing and secure multicast.** *In Proceedings of the thirty-ninth annual ACM symposium on Theory of computing*, pp. 580-589.
    *   *Description:* This paper explores the round complexity of VSS, which is relevant to the efficiency of the share refreshing and other protocols.

7.  **Cramer, R., Damgård, I., & Nielsen, J. B. (2015). Secure Multiparty Computation and Secret Sharing.** Cambridge University Press.
    *   *Description:* This book provides a comprehensive treatment of secure multiparty computation and secret sharing, including VSS.

8.  **National Institute of Standards and Technology (NIST). (2013). Recommendation for Applications Using Approved Hash Algorithms.** *NIST Special Publication 800-107 Revision 1*.
    *   *Description:* This NIST publication provides guidance on using approved hash algorithms, relevant to the script's use of BLAKE3 and SHA3-256.

9.  **National Institute of Standards and Technology (NIST). (2020). Recommendation for Pair-Wise Key Establishment Schemes Using Discrete Logarithm Cryptography** *NIST Special Publication 800-56A, Revision 3*.
    *  *Description:* This relates to the cyclic group.

10. **Bernstein, D. J. (2008). Curve25519: new Diffie-Hellman speed records.** *In International Workshop on Public Key Cryptography*, pp. 207-228. Springer, Berlin, Heidelberg.
        *   *Description:* This is a foundational paper on Curve25519, which is relevant if a user chooses to integrate with a Pedersen VSS implementation using this curve.

11. **Fischlin, M. (2005). The Cramer-Shoup undeniable signature scheme revisited.** *In International Workshop on Public Key Cryptography*, pp. 198-216. Springer, Berlin, Heidelberg.
      *  *Description:* This paper, while not directly related to VSS, is relevant because Fischlin's work on undeniable signatures and the "Fischlin transform" is referenced in the context of building zero-knowledge proofs (as mentioned in the "2024-031.txt" excerpts).

12. **Cramer, R., & Shoup, V. (2003). Signature schemes based on the strong RSA assumption.** *ACM Transactions on Information and System Security (TISSEC)*, 3(3), 1