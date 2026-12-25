with CryptoLib.ASN1;
with CryptoLib.ASN1.Errors;
with CryptoLib.X509;
with CryptoLib.X509.Certificates;

--  @summary Reading and verifying CMS SignedData (RFC 5652).
--
--  @description
--  A SignedData carries one or more signer infos, each a signature by one
--  key over the content's digest, together with the certificates and CRLs
--  the signer chose to include. PDF signatures, S/MIME messages and RFC 3161
--  time-stamp tokens are all SignedData, which is why this reader takes the
--  encoding it is most often given rather than the one RFC 5652 prefers:
--  BER, indefinite lengths included, because that is what a streaming signer
--  writes (Acrobat among them). What is signed is not BER: the signed
--  attributes are hashed in their DER encoding, so a SET that is not one
--  definite-length element is refused rather than re-encoded and guessed at.
--
--  Decoding and verification are separate, as they are for certificates.
--  Decode checks the structure and records where each part is. Verify_Signer
--  answers one question: is this signer info's signature this certificate's
--  key over a content with this digest? It does not say whether the
--  certificate is trusted, current or unrevoked; that is path validation's
--  question, asked with CryptoLib.X509.Validation and the certificates and
--  CRLs this package hands out. The content is never hashed here: the caller
--  supplies its digest, so content that is too large to hold, or detached
--  and spread over a file as a PDF signature's byte range is, costs nothing
--  to verify.
--
--  SHA-1 is recognised and verified, so that old signatures can be checked
--  and reported for what they are. Whether a SHA-1 signature is acceptable
--  is the caller's decision, made from Signer_Digest.
package CryptoLib.CMS is

   subtype Octets is CryptoLib.ASN1.Octets;
   subtype Offset is CryptoLib.ASN1.Offset;
   subtype Decode_Status is CryptoLib.ASN1.Errors.Decode_Status;
   subtype Decode_Limits is CryptoLib.ASN1.Decode_Limits;
   subtype Certificate is CryptoLib.X509.Certificates.Certificate;
   subtype Certificate_Time is CryptoLib.X509.Certificate_Time;

   --  The most certificates, CRLs and signer infos one SignedData may carry.
   --  A larger one is refused with Size_Limit_Exceeded rather than read in
   --  part.
   Maximum_Certificates : constant := 64;
   Maximum_CRLs         : constant := 32;
   Maximum_Signers      : constant := 8;

   --  The most pieces encapsulated content may come in, when a streaming
   --  signer wrote it as a constructed OCTET STRING.
   Maximum_Content_Fragments : constant := 256;

   --  Which digest a signer info names.
   --  @enum SHA1 SHA-1, recognised for old signatures and weak
   --  @enum SHA256 SHA-256
   --  @enum SHA384 SHA-384
   --  @enum SHA512 SHA-512
   --  @enum Unknown_Digest a digest this package does not implement; its
   --  signatures give Unsupported_Algorithm
   type Digest_Algorithm is (SHA1, SHA256, SHA384, SHA512, Unknown_Digest);

   --  How a signer info names its certificate (RFC 5652 5.3).
   --  @enum Issuer_And_Serial the issuer's name and the serial number
   --  @enum Key_Identifier the certificate's subject key identifier
   type Signer_Identifier_Kind is (Issuer_And_Serial, Key_Identifier);

   --  The answer to Verify_Signer.
   --  @enum Valid the signature is the certificate key's over a content with
   --  the given digest, and the signed attributes agree with the content
   --  @enum Digest_Mismatch the messageDigest attribute is not the given
   --  digest: the content is not what was signed
   --  @enum Content_Type_Mismatch the contentType attribute is missing or
   --  names another type than the SignedData's content
   --  @enum Invalid_Signature the signature is well formed and does not
   --  verify under the certificate's key
   --  @enum Algorithm_Mismatch the signature algorithm, the digest and the key
   --  cannot go together
   --  @enum Unsupported_Algorithm a digest or signature algorithm this
   --  package does not verify; nothing was decided
   --  @enum Malformed_Signature the signature or the key is not shaped like
   --  one for its algorithm
   --  @enum Missing_Input no such signer, no decoded certificate, or an empty
   --  digest
   type Verification_Result is
     (Valid,
      Digest_Mismatch,
      Content_Type_Mismatch,
      Invalid_Signature,
      Algorithm_Mismatch,
      Unsupported_Algorithm,
      Malformed_Signature,
      Missing_Input);

   --  Render a verification result as short diagnostic text.
   --  @param Result the result to describe
   --  @return lower-case text naming the result
   function Result_Image (Result : Verification_Result) return String;

   --  A decoded SignedData. Holds a copy of its encoding.
   type Signed_Data (Length : Offset) is private;

   --  Decode a ContentInfo that carries a SignedData.
   --
   --  Check Status first: on failure the result is empty and its accessors
   --  return empty values. Allow_Padding admits zero octets after the
   --  ContentInfo, as a PDF signature's /Contents string has, reserving room
   --  for a signature of unknown size; any other trailing octet is refused.
   --  @param Data the encoding, BER or DER
   --  @param Limits the bounds the caller is willing to decode within
   --  @param Status Ok on success, otherwise why the input was refused
   --  @param Allow_Padding whether zero octets may follow the ContentInfo
   --  @return the decoded SignedData, or an empty one on failure
   function Decode
     (Data          : Octets;
      Limits        : Decode_Limits;
      Status        : out Decode_Status;
      Allow_Padding : Boolean := False) return Signed_Data;

   --  Is this a SignedData that decoded successfully?
   --  @param Item the SignedData
   --  @return True when it holds a decoded encoding
   function Is_Present (Item : Signed_Data) return Boolean;

   --  The encapsulated content's type, as the content octets of its OBJECT
   --  IDENTIFIER (compare with CryptoLib.ASN1.OIDs).
   --  @param Item the SignedData
   --  @return the content type, empty when Item is empty
   function Content_Type (Item : Signed_Data) return Octets;

   --  Does the SignedData carry its content, rather than being detached?
   --  @param Item the SignedData
   --  @return True when the encapsulated content is present
   function Has_Content (Item : Signed_Data) return Boolean;

   --  The encapsulated content: the value of its OCTET STRING, joined from
   --  its pieces when it was written as a constructed one.
   --  @param Item the SignedData
   --  @return the content, empty when detached
   function Content (Item : Signed_Data) return Octets;

   --  How many certificates the SignedData carries.
   --  @param Item the SignedData
   --  @return the number of certificates, alternative formats not counted
   function Certificate_Count (Item : Signed_Data) return Natural;

   --  One carried certificate's encoding, for CryptoLib.X509.Certificates.
   --  @param Item the SignedData
   --  @param Index which certificate, from 1
   --  @return the certificate's DER, empty when Index is out of range
   function Certificate_Bytes
     (Item : Signed_Data; Index : Positive) return Octets;

   --  How many CRLs the SignedData carries.
   --  @param Item the SignedData
   --  @return the number of CRLs, other revocation formats not counted
   function CRL_Count (Item : Signed_Data) return Natural;

   --  One carried CRL's encoding, for CryptoLib.X509.CRLs.
   --  @param Item the SignedData
   --  @param Index which CRL, from 1
   --  @return the CRL's DER, empty when Index is out of range
   function CRL_Bytes (Item : Signed_Data; Index : Positive) return Octets;

   --  How many signer infos the SignedData carries.
   --  @param Item the SignedData
   --  @return the number of signers
   function Signer_Count (Item : Signed_Data) return Natural;

   --  How a signer names its certificate.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the identifier's kind
   function Signer_Kind
     (Item : Signed_Data; Index : Positive) return Signer_Identifier_Kind;

   --  The issuer name a signer gives, as its full DER Name.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the issuer, empty for a key identifier
   function Signer_Issuer (Item : Signed_Data; Index : Positive) return Octets;

   --  The serial number a signer gives, the INTEGER's content octets.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the serial number, empty for a key identifier
   function Signer_Serial (Item : Signed_Data; Index : Positive) return Octets;

   --  The subject key identifier a signer gives.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the key identifier, empty for an issuer and serial
   function Signer_Key_Identifier
     (Item : Signed_Data; Index : Positive) return Octets;

   --  The digest a signer took of the content.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the digest algorithm, Unknown_Digest when it is not one of ours
   function Signer_Digest
     (Item : Signed_Data; Index : Positive) return Digest_Algorithm;

   --  The signature algorithm a signer names, as OID content octets.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the algorithm identifier's OBJECT IDENTIFIER content
   function Signer_Signature_Algorithm
     (Item : Signed_Data; Index : Positive) return Octets;

   --  Does the signer sign attributes, rather than the content's digest
   --  alone?
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return True when the signer info has signed attributes
   function Has_Signed_Attributes
     (Item : Signed_Data; Index : Positive) return Boolean;

   --  One signed attribute's value.
   --
   --  Decode refuses a signer whose signed attributes name one type twice,
   --  so there is at most one to find.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @param Identifier the attribute type, as OID content octets
   --  @return the first value's full encoding, tag and length included;
   --  empty when the attribute is absent
   function Signed_Attribute
     (Item : Signed_Data; Index : Positive; Identifier : Octets) return Octets;

   --  One unsigned attribute's value, such as a time-stamp token.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @param Identifier the attribute type, as OID content octets
   --  @return the first value of the first such attribute, tag and length
   --  included; empty when absent
   function Unsigned_Attribute
     (Item : Signed_Data; Index : Positive; Identifier : Octets) return Octets;

   --  The content digest a signer's messageDigest attribute states.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the digest, empty when the signer has no such attribute
   function Message_Digest
     (Item : Signed_Data; Index : Positive) return Octets;

   --  Does the signer state a signing time? It is the signer's own claim,
   --  not a time stamp.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return True when a signingTime attribute decodes
   function Has_Signing_Time
     (Item : Signed_Data; Index : Positive) return Boolean;

   --  The signing time a signer states.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the time, all zero when Has_Signing_Time is False
   function Signing_Time
     (Item : Signed_Data; Index : Positive) return Certificate_Time;

   --  The signature value itself, the OCTET STRING's content. A time stamp
   --  over a signature is a time stamp over these octets.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the signature, empty when Index is out of range
   function Signature_Value
     (Item : Signed_Data; Index : Positive) return Octets;

   --  Find the carried certificate a signer names.
   --
   --  Only the SignedData's own certificates are searched. A signer whose
   --  certificate was left out has to be matched by the caller against the
   --  certificates it has, with Matches_Signer.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @return the certificate's index for Certificate_Bytes, zero when none
   --  matches
   function Find_Signer_Certificate
     (Item : Signed_Data; Index : Positive) return Natural;

   --  Is this the certificate a signer names?
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @param Candidate the certificate to compare
   --  @return True when its issuer and serial, or its subject key
   --  identifier, are the ones the signer gives
   function Matches_Signer
     (Item      : Signed_Data;
      Index     : Positive;
      Candidate : Certificate) return Boolean;

   --  The digest of some octets under a digest algorithm, for a caller that
   --  holds the content.
   --  @param Kind which digest; Unknown_Digest gives an empty result
   --  @param Data the octets to hash
   --  @return the digest
   function Digest_Of (Kind : Digest_Algorithm; Data : Octets) return Octets;

   --  Is a signer's signature this certificate's key over a content with
   --  this digest?
   --
   --  With signed attributes, the messageDigest attribute must equal
   --  Content_Digest and the contentType attribute must name the content's
   --  type; the signature is then over the attributes' DER encoding. Without
   --  them, the signature is over Content_Digest itself, which Ed25519 and
   --  RSA-PSS cannot be (they sign a message, not a digest) and so give
   --  Unsupported_Algorithm.
   --  @param Item the SignedData
   --  @param Index which signer, from 1
   --  @param Content_Digest the content's digest under Signer_Digest
   --  @param Signer the certificate whose key is proposed as the signer's
   --  @return Valid only when every check holds
   function Verify_Signer
     (Item           : Signed_Data;
      Index          : Positive;
      Content_Digest : Octets;
      Signer         : Certificate) return Verification_Result;

private

   type Span is record
      First : Offset := 1;
      Last  : Offset := 0;
   end record;

   type Span_Array is array (Positive range <>) of Span;

   type Signer_Record is record
      Kind            : Signer_Identifier_Kind := Issuer_And_Serial;
      Issuer          : Span;
      Serial          : Span;
      Key_Id          : Span;
      Digest          : Digest_Algorithm := Unknown_Digest;
      Signature_OID   : Span;
      Signature_Parms : Span;
      Signed_Attrs    : Span;
      Message_Digest  : Span;
      Content_Type    : Span;
      Has_Time        : Boolean := False;
      Time            : Certificate_Time;
      Signature       : Span;
      Unsigned_Attrs  : Span;
   end record;

   type Signer_Array is array (1 .. Maximum_Signers) of Signer_Record;

   type Signed_Data (Length : Offset) is record
      Present      : Boolean := False;
      Data         : Octets (1 .. Length) := [others => 0];
      Content_OID  : Span;
      Has_Content  : Boolean := False;
      Content      : Span;
      Fragments    : Span_Array (1 .. Maximum_Content_Fragments);
      Pieces       : Natural := 0;
      Certificates : Span_Array (1 .. Maximum_Certificates);
      Cert_Count   : Natural := 0;
      CRLs         : Span_Array (1 .. Maximum_CRLs);
      CRL_Count    : Natural := 0;
      Signers      : Signer_Array;
      Signer_Count : Natural := 0;
   end record;

end CryptoLib.CMS;
