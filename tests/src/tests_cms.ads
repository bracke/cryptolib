with AUnit;
with AUnit.Test_Cases;

--  CMS SignedData (RFC 5652) and RFC 3161 time-stamp tokens.
--
--  The vectors are OpenSSL's, in CMS_Vectors: decoding in DER and BER,
--  verification under RSA PKCS#1 v1.5, RSA-PSS and ECDSA, SHA-1 and the
--  SHA-2 digests, signers named both ways, and what tampering, truncation
--  and padding do.
package Tests_CMS is

   type Test_Case is new AUnit.Test_Cases.Test_Case with null record;

   overriding procedure Register_Tests (Item : in out Test_Case);
   overriding function Name (Item : Test_Case) return AUnit.Message_String;

end Tests_CMS;
