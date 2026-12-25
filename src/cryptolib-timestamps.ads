with CryptoLib.ASN1;
with CryptoLib.ASN1.Errors;
with CryptoLib.CMS;
with CryptoLib.X509;
with CryptoLib.X509.Certificates;

--  @summary Reading and verifying RFC 3161 time-stamp tokens.
--
--  @description
--  A time-stamp token is a CMS SignedData whose content is a TSTInfo: a
--  time-stamping authority's signed statement that a digest existed at a
--  time. The digest, the message imprint, is of whatever was stamped: a
--  signature value, for a time stamp on a signature, or a whole document.
--
--  As with CryptoLib.CMS, verification says only that the token is the
--  authority's statement about this digest, made with a certificate issued
--  for time stamping. Whether the authority is trusted is path validation's
--  question, asked of the certificate the token names.
package CryptoLib.Timestamps is

   subtype Octets is CryptoLib.ASN1.Octets;
   subtype Offset is CryptoLib.ASN1.Offset;
   subtype Decode_Status is CryptoLib.ASN1.Errors.Decode_Status;
   subtype Decode_Limits is CryptoLib.ASN1.Decode_Limits;
   subtype Certificate is CryptoLib.X509.Certificates.Certificate;
   subtype Certificate_Time is CryptoLib.X509.Certificate_Time;

   --  The answer to Verify.
   --  @enum Valid the token is the certificate's statement about this digest
   --  @enum Imprint_Mismatch the token's message imprint is not this digest,
   --  or not under the digest algorithm it names
   --  @enum Not_Time_Stamping_Certificate the certificate's extended key usage
   --  is not the critical, sole time-stamping purpose RFC 3161 2.3 requires
   --  @enum Signature_Not_Valid the token's CMS signature did not verify;
   --  Verification.Signature says why
   type Verification_Result is
     (Valid,
      Imprint_Mismatch,
      Not_Time_Stamping_Certificate,
      Signature_Not_Valid);

   --  A verification's outcome.
   --  @field Result the overall answer
   --  @field Signature the CMS signature check's own answer, Valid unless
   --  Result is Signature_Not_Valid
   type Verification is record
      Result    : Verification_Result := Signature_Not_Valid;
      Signature : CryptoLib.CMS.Verification_Result :=
        CryptoLib.CMS.Missing_Input;
   end record;

   --  A decoded time-stamp token.
   type Token (Length : Offset) is private;

   --  Decode a time-stamp token: a ContentInfo carrying a SignedData whose
   --  content is a DER TSTInfo.
   --  @param Data the token's encoding
   --  @param Limits the bounds the caller is willing to decode within
   --  @param Status Ok on success, otherwise why the token was refused
   --  @param Allow_Padding whether zero octets may follow the token, as in a
   --  PDF document time stamp's /Contents
   --  @return the token, or an empty one on failure
   function Decode
     (Data          : Octets;
      Limits        : Decode_Limits;
      Status        : out Decode_Status;
      Allow_Padding : Boolean := False) return Token;

   --  Is this a token that decoded successfully?
   --  @param Item the token
   --  @return True when it holds a decoded token
   function Is_Present (Item : Token) return Boolean;

   --  The token's SignedData, for its certificates and signer.
   --  @param Item the token
   --  @return the SignedData
   function Signed (Item : Token) return CryptoLib.CMS.Signed_Data;

   --  The digest algorithm of the message imprint.
   --  @param Item the token
   --  @return the algorithm, Unknown_Digest when not one CryptoLib.CMS knows
   function Imprint_Algorithm
     (Item : Token) return CryptoLib.CMS.Digest_Algorithm;

   --  The message imprint: the digest that was stamped.
   --  @param Item the token
   --  @return the digest
   function Imprint (Item : Token) return Octets;

   --  When the authority says the digest existed, to the second; fractions
   --  of a second are read and dropped.
   --  @param Item the token
   --  @return the generation time, in UTC
   function Generation_Time (Item : Token) return Certificate_Time;

   --  The token's serial number, the INTEGER's content octets.
   --  @param Item the token
   --  @return the serial number
   function Serial_Number (Item : Token) return Octets;

   --  The authority's policy, as OID content octets.
   --  @param Item the token
   --  @return the policy identifier
   function Policy (Item : Token) return Octets;

   --  Does the token carry a nonce?
   --  @param Item the token
   --  @return True when it does
   function Has_Nonce (Item : Token) return Boolean;

   --  The nonce, the INTEGER's content octets.
   --  @param Item the token
   --  @return the nonce, empty when absent
   function Nonce (Item : Token) return Octets;

   --  Is this token the certificate's statement about this digest?
   --
   --  The imprint must equal Digest; the certificate must carry the critical,
   --  sole time-stamping purpose; and the token's single signer must verify
   --  under the certificate over the TSTInfo.
   --  @param Item the token
   --  @param Digest the digest of what was stamped, under Imprint_Algorithm
   --  @param Authority the certificate proposed as the authority's
   --  @return the outcome
   function Verify
     (Item      : Token;
      Digest    : Octets;
      Authority : Certificate) return Verification;

private

   Maximum_Field : constant := 64;

   subtype Field is Octets (1 .. Maximum_Field);

   type Token (Length : Offset) is record
      Present        : Boolean := False;
      Signed         : CryptoLib.CMS.Signed_Data (Length);
      Imprint_Kind   : CryptoLib.CMS.Digest_Algorithm :=
        CryptoLib.CMS.Unknown_Digest;
      Imprint        : Field := [others => 0];
      Imprint_Length : Natural := 0;
      Time           : Certificate_Time;
      Serial         : Field := [others => 0];
      Serial_Length  : Natural := 0;
      Policy         : Field := [others => 0];
      Policy_Length  : Natural := 0;
      Has_Nonce      : Boolean := False;
      Nonce          : Field := [others => 0];
      Nonce_Length   : Natural := 0;
   end record;

end CryptoLib.Timestamps;
