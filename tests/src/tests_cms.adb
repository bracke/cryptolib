with Ada.Streams;

with CryptoLib.ASN1;
with CryptoLib.ASN1.Errors;
with CryptoLib.ASN1.OIDs;
with CryptoLib.CMS;
with CryptoLib.Timestamps;
with CryptoLib.X509;
with CryptoLib.X509.Certificates;

with CMS_Vectors;
with Tests_Support;

package body Tests_CMS is

   use type Ada.Streams.Stream_Element;
   use type Ada.Streams.Stream_Element_Offset;
   use type Ada.Streams.Stream_Element_Array;
   use type CryptoLib.ASN1.Errors.Decode_Status;
   use type CryptoLib.CMS.Digest_Algorithm;
   use type CryptoLib.CMS.Signer_Identifier_Kind;
   use type CryptoLib.CMS.Verification_Result;
   use type CryptoLib.Timestamps.Verification_Result;

   package CMS renames CryptoLib.CMS;
   package TS renames CryptoLib.Timestamps;
   package X509C renames CryptoLib.X509.Certificates;

   subtype Octets is Ada.Streams.Stream_Element_Array;

   Limits : constant CryptoLib.ASN1.Decode_Limits := CryptoLib.ASN1.Default_Limits;

   procedure Check (Condition : Boolean; Message : String) renames Tests_Support.Check;

   function Hex (Text : String) return Octets renames Tests_Support.Bytes_From_Hex;

   function Message return Octets is (Tests_Support.Bytes_From_String (CMS_Vectors.Message));

   function Decoded (Text : String) return CMS.Signed_Data is
      Status : CryptoLib.ASN1.Errors.Decode_Status;
      Result : constant CMS.Signed_Data := CMS.Decode (Hex (Text), Limits, Status);
   begin
      Check (Status = CryptoLib.ASN1.Errors.Ok,
             "vector of" & Text'Length'Image & " hex digits decodes: " & Status'Image);
      return Result;
   end Decoded;

   --  The signer's certificate, taken from the SignedData itself.
   function Signer_Of (Item : CMS.Signed_Data) return X509C.Certificate is
      Status : CryptoLib.ASN1.Errors.Decode_Status;
      Index  : constant Natural := CMS.Find_Signer_Certificate (Item, 1);
   begin
      Check (Index > 0, "signer certificate is carried");
      return X509C.Decode_DER (CMS.Certificate_Bytes (Item, Index), Limits, Status);
   end Signer_Of;

   function Verify (Text : String) return CMS.Verification_Result is
      Item : constant CMS.Signed_Data := Decoded (Text);
   begin
      return CMS.Verify_Signer
        (Item, 1, CMS.Digest_Of (CMS.Signer_Digest (Item, 1), Message), Signer_Of (Item));
   end Verify;

   procedure Check_CMS_Decode is
      Item : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_SHA256);
      Time : constant CryptoLib.X509.Certificate_Time := CMS.Signing_Time (Item, 1);
      Status : CryptoLib.ASN1.Errors.Decode_Status;
      Signer : constant X509C.Certificate :=
        X509C.Decode_DER (CMS.Certificate_Bytes (Item, CMS.Find_Signer_Certificate (Item, 1)), Limits, Status);
   begin
      Check (CMS.Is_Present (Item), "decoded SignedData is present");
      Check (CMS.Content_Type (Item) = CryptoLib.ASN1.OIDs.PKCS7_Data, "content type is id-data");
      Check (not CMS.Has_Content (Item), "detached signature carries no content");
      Check (CMS.Certificate_Count (Item) = 2, "signer and CA certificates carried");
      Check (CMS.CRL_Count (Item) = 0, "no CRLs carried");
      Check (CMS.Signer_Count (Item) = 1, "one signer");
      Check (CMS.Signer_Kind (Item, 1) = CMS.Issuer_And_Serial, "signer named by issuer and serial");
      Check (CMS.Signer_Serial (Item, 1) = Hex ("1001"), "signer serial 4097");
      Check (CMS.Signer_Digest (Item, 1) = CMS.SHA256, "signer digest SHA-256");
      Check (CMS.Has_Signed_Attributes (Item, 1), "signer signs attributes");
      Check (CMS.Message_Digest (Item, 1) = CMS.Digest_Of (CMS.SHA256, Message), "messageDigest is the content's");
      Check (CMS.Has_Signing_Time (Item, 1) and then Time.Year = 2026 and then Time.Month = 12
             and then Time.Day = 25, "signing time read");
      Check (CMS.Signature_Value (Item, 1)'Length = 256, "RSA-2048 signature value");
      Check (X509C.Subject_Common_Name (Signer) = "RSA Signer", "signer certificate found");
      Check (CMS.Matches_Signer (Item, 1, Signer), "signer matches its certificate");
      declare
         CA : constant X509C.Certificate :=
           X509C.Decode_DER
             (CMS.Certificate_Bytes (Item, (if CMS.Find_Signer_Certificate (Item, 1) = 1 then 2 else 1)),
              Limits, Status);
      begin
         Check (not CMS.Matches_Signer (Item, 1, CA), "CA certificate is not the signer's");
      end;
      Check (CMS.Signed_Attribute (Item, 1, CryptoLib.ASN1.OIDs.Content_Type_Attribute)
             = [16#06#, 16#09#] & CryptoLib.ASN1.OIDs.PKCS7_Data, "signed contentType attribute found");
      Check (CMS.Signed_Attribute (Item, 1, CryptoLib.ASN1.OIDs.Time_Stamp_Token_Attribute)'Length = 0,
             "absent signed attribute is empty");
      Check (CMS.Certificate_Bytes (Item, 3)'Length = 0 and then CMS.Signature_Value (Item, 2)'Length = 0,
             "out-of-range indexes give empty values");

      declare
         Keyed : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_Key_Id);
      begin
         Check (CMS.Signer_Kind (Keyed, 1) = CMS.Key_Identifier, "-keyid names the signer by key identifier");
         Check (CMS.Signer_Key_Identifier (Keyed, 1)'Length = 20, "key identifier read");
         Check (CMS.Find_Signer_Certificate (Keyed, 1) > 0, "certificate found by key identifier");
      end;

      declare
         BER : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_BER);
      begin
         Check (Hex (CMS_Vectors.RSA_BER) (1 .. 2) = [16#30#, 16#80#], "vector uses the indefinite form");
         Check (CMS.Certificate_Count (BER) = 1 and then CMS.Signer_Count (BER) = 1, "BER structure read");
         Check (CMS.Has_Content (BER) and then CMS.Content (BER) = Message,
                "constructed OCTET STRING content joined");
      end;

      declare
         Attached : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_Attached);
      begin
         Check (CMS.Has_Content (Attached) and then CMS.Content (Attached) = Message,
                "encapsulated content read");
      end;
   end Check_CMS_Decode;

   procedure Check_CMS_Verify is
   begin
      Check (Verify (CMS_Vectors.RSA_SHA256) = CMS.Valid, "RSA SHA-256 with attributes verifies");
      Check (Verify (CMS_Vectors.RSA_No_Attributes) = CMS.Valid, "RSA without attributes verifies");
      Check (Verify (CMS_Vectors.RSA_SHA1) = CMS.Valid, "legacy RSA SHA-1 verifies");
      Check (CMS.Signer_Digest (Decoded (CMS_Vectors.RSA_SHA1), 1) = CMS.SHA1, "SHA-1 is reported as SHA-1");
      Check (Verify (CMS_Vectors.EC_SHA384) = CMS.Valid, "ECDSA P-256 SHA-384 verifies");
      Check (Verify (CMS_Vectors.RSA_Key_Id) = CMS.Valid, "signer named by key identifier verifies");
      Check (Verify (CMS_Vectors.RSA_PSS) = CMS.Valid, "RSA-PSS verifies");
      Check (Verify (CMS_Vectors.RSA_BER) = CMS.Valid, "BER-encoded signature verifies");

      declare
         Status : CryptoLib.ASN1.Errors.Decode_Status;
         Signer : constant X509C.Certificate :=
           X509C.Decode_DER (Hex (CMS_Vectors.Ed25519_Signer), CryptoLib.ASN1.Default_Limits, Status);
      begin
         Check (Status = CryptoLib.ASN1.Errors.Ok, "Ed25519 signer certificate decodes");
         Check (CMS.Verify_Signer
                  (Decoded (CMS_Vectors.Ed25519_SHA512), 1, Hex (CMS_Vectors.Ed25519_SHA512_Content_Digest), Signer)
                = CMS.Valid, "Ed25519 with SHA-512 verifies");
         Check (CMS.Verify_Signer
                  (Decoded (CMS_Vectors.Ed25519_SHA256), 1, Hex (CMS_Vectors.Ed25519_SHA256_Content_Digest), Signer)
                = CMS.Algorithm_Mismatch, "Ed25519 with another digest than SHA-512 is refused (RFC 8419)");
      end;

      declare
         Attached : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_Attached);
      begin
         Check (CMS.Verify_Signer
                  (Attached, 1, CMS.Digest_Of (CMS.SHA256, CMS.Content (Attached)), Signer_Of (Attached))
                = CMS.Valid, "attached signature verifies over its own content");
      end;
   end Check_CMS_Verify;

   --  How a decode ends; a result that is present is exactly one that is Ok.
   function Status_Of
     (Data : Octets; Allow_Padding : Boolean := False) return CryptoLib.ASN1.Errors.Decode_Status
   is
      Status : CryptoLib.ASN1.Errors.Decode_Status;
      Item   : constant CMS.Signed_Data := CMS.Decode (Data, Limits, Status, Allow_Padding);
   begin
      Check (CMS.Is_Present (Item) = (Status = CryptoLib.ASN1.Errors.Ok), "presence agrees with the status");
      return Status;
   end Status_Of;

   procedure Refuse_Truncations (Text : String) is
      Data  : constant Octets := Hex (Text);
      Clean : Boolean := True;
   begin
      for Last in Data'First .. Data'Last - 1 loop
         if Status_Of (Data (Data'First .. Last)) = CryptoLib.ASN1.Errors.Ok then
            Clean := False;
         end if;
      end loop;
      Check (Clean, "no truncation decodes");
   end Refuse_Truncations;

   procedure Check_CMS_Rejects is
      Item    : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_SHA256);
      Signer  : constant X509C.Certificate := Signer_Of (Item);
      Other   : Octets := Message;
      Status  : CryptoLib.ASN1.Errors.Decode_Status;
   begin
      Other (Other'First) := Other (Other'First) xor 1;
      Check (CMS.Verify_Signer (Item, 1, CMS.Digest_Of (CMS.SHA256, Other), Signer) = CMS.Digest_Mismatch,
             "changed content is a digest mismatch");
      Check (CMS.Verify_Signer (Item, 1, CMS.Digest_Of (CMS.SHA1, Message), Signer) = CMS.Digest_Mismatch,
             "a digest of the wrong length is a mismatch");
      Check (CMS.Verify_Signer (Item, 1, [1 .. 0 => 0], Signer) = CMS.Missing_Input, "empty digest refused");
      Check (CMS.Verify_Signer (Item, 2, CMS.Digest_Of (CMS.SHA256, Message), Signer) = CMS.Missing_Input,
             "no second signer");

      declare
         No_Attributes : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_No_Attributes);
      begin
         Check (CMS.Verify_Signer
                  (No_Attributes, 1, CMS.Digest_Of (CMS.SHA256, Other), Signer_Of (No_Attributes))
                = CMS.Invalid_Signature, "changed content fails a signature without attributes");
      end;

      declare
         EC : constant CMS.Signed_Data := Decoded (CMS_Vectors.EC_SHA384);
      begin
         Check (CMS.Verify_Signer (EC, 1, CMS.Digest_Of (CMS.SHA384, Message), Signer) = CMS.Algorithm_Mismatch,
                "an RSA key cannot be an ECDSA signer");
         Check (CMS.Verify_Signer (Item, 1, CMS.Digest_Of (CMS.SHA256, Message), Signer_Of (EC))
                = CMS.Algorithm_Mismatch, "an EC key cannot be an RSA signer");
      end;

      --  The signature is the encoding's last 256 octets.
      declare
         Data : Octets := Hex (CMS_Vectors.RSA_SHA256);
      begin
         Data (Data'Last) := Data (Data'Last) xor 16#01#;
         declare
            Changed : constant CMS.Signed_Data := CMS.Decode (Data, Limits, Status);
         begin
            Check (Status = CryptoLib.ASN1.Errors.Ok, "tampered signature still decodes");
            Check (CMS.Verify_Signer (Changed, 1, CMS.Digest_Of (CMS.SHA256, Message), Signer)
                   = CMS.Invalid_Signature, "tampered signature is invalid");
         end;
      end;

      --  A changed signed attribute: the last digit of the signing time.
      declare
         Data  : Octets := Hex (CMS_Vectors.RSA_SHA256);
         Found : Boolean := False;
      begin
         --  Backwards: the certificates' validity times come first.
         for Index in reverse Data'First .. Data'Last - 14 loop
            if Data (Index) = 16#17# and then Data (Index + 1) = 16#0D# and then Data (Index + 14) = Character'Pos ('Z')
            then
               Data (Index + 13) := (if Data (Index + 13) = Character'Pos ('0') then Character'Pos ('1')
                                     else Character'Pos ('0'));
               Found := True;
               exit;
            end if;
         end loop;
         Check (Found, "signing time found in the encoding");
         declare
            Changed : constant CMS.Signed_Data := CMS.Decode (Data, Limits, Status);
         begin
            Check (CMS.Verify_Signer (Changed, 1, CMS.Digest_Of (CMS.SHA256, Message), Signer)
                   = CMS.Invalid_Signature, "changed signed attribute invalidates the signature");
         end;
      end;

      --  Padding, as a PDF /Contents string has it.
      declare
         Padded : constant Octets := Hex (CMS_Vectors.RSA_SHA256) & [1 .. 64 => 0];
         Junk   : constant Octets := Hex (CMS_Vectors.RSA_SHA256) & [1 .. 4 => 0] & [1 => 1];
      begin
         Check (Status_Of (Padded) = CryptoLib.ASN1.Errors.Trailing_Data, "padding refused unless allowed");
         Check (Status_Of (Padded, Allow_Padding => True) = CryptoLib.ASN1.Errors.Ok,
                "zero padding allowed when asked for");
         Check (Status_Of (Junk, Allow_Padding => True) = CryptoLib.ASN1.Errors.Trailing_Data,
                "non-zero trailing octet refused");
      end;

      --  Every truncation is refused, in both encodings.
      Refuse_Truncations (CMS_Vectors.RSA_SHA256);
      Refuse_Truncations (CMS_Vectors.RSA_BER);

      Check (Status_Of (Hex ("3080")) = CryptoLib.ASN1.Errors.Truncated_Input, "bare indefinite header refused");
      Check (Status_Of ([1 .. 0 => 0]) = CryptoLib.ASN1.Errors.Truncated_Input, "empty input refused");

      --  Nesting beyond the limit is refused rather than followed.
      declare
         Deep : Octets (1 .. 400);
      begin
         for Index in 1 .. 200 loop
            Deep (Ada.Streams.Stream_Element_Offset (2 * Index - 1)) := 16#30#;
            Deep (Ada.Streams.Stream_Element_Offset (2 * Index)) := 16#80#;
         end loop;
         Check (Status_Of (Deep) = CryptoLib.ASN1.Errors.Excessive_Nesting, "deep indefinite nesting refused");
      end;
   end Check_CMS_Rejects;

   procedure Check_Timestamps is
      Read   : CryptoLib.ASN1.Errors.Decode_Status;
      Token  : constant TS.Token := TS.Decode (Hex (CMS_Vectors.Token), Limits, Read);
      Status : CryptoLib.ASN1.Errors.Decode_Status;
      Signed : constant CMS.Signed_Data := TS.Signed (Token);
      Index  : constant Natural := CMS.Find_Signer_Certificate (Signed, 1);
      Authority : constant X509C.Certificate :=
        X509C.Decode_DER (CMS.Certificate_Bytes (Signed, Index), Limits, Status);
      Digest : constant Octets := CMS.Digest_Of (CMS.SHA256, Message);
      Time   : constant CryptoLib.X509.Certificate_Time := TS.Generation_Time (Token);
   begin
      Check (TS.Is_Present (Token) and then Read = CryptoLib.ASN1.Errors.Ok, "token decodes");
      Check (Status = CryptoLib.ASN1.Errors.Ok, "authority certificate decodes");
      Check (TS.Imprint_Algorithm (Token) = CMS.SHA256 and then TS.Imprint (Token) = Digest,
             "imprint is SHA-256 of the message");
      Check (Time.Year = 2026 and then Time.Month = 12 and then Time.Day = 25 and then Time.Hour = 12
             and then Time.Minute = 37 and then Time.Second = 4, "generation time read");
      Check (TS.Serial_Number (Token) = [1 => 2], "serial number read");
      Check (TS.Policy (Token) = [16#2A#, 16#03#, 16#04#, 16#01#], "policy 1.2.3.4.1 read");
      Check (not TS.Has_Nonce (Token), "no nonce");
      Check (X509C.Subject_Common_Name (Authority) = "Test TSA", "authority certificate carried");

      Check (TS.Verify (Token, Digest, Authority).Result = TS.Valid, "token verifies");
      declare
         Other : Octets := Digest;
      begin
         Other (1) := Other (1) xor 1;
         Check (TS.Verify (Token, Other, Authority).Result = TS.Imprint_Mismatch, "other digest is a mismatch");
      end;
      declare
         Plain : constant CMS.Signed_Data := Decoded (CMS_Vectors.RSA_SHA256);
      begin
         Check (TS.Verify (Token, Digest, Signer_Of (Plain)).Result = TS.Not_Time_Stamping_Certificate,
                "a certificate without the time-stamping purpose is refused");
      end;

      declare
         Fraction : constant TS.Token := TS.Decode (Hex (CMS_Vectors.Token_Fraction), Limits, Status);
         At_Time  : constant CryptoLib.X509.Certificate_Time := TS.Generation_Time (Fraction);
      begin
         Check (TS.Is_Present (Fraction), "token with a fractional time decodes");
         Check (At_Time.Minute = 44 and then At_Time.Second = 37, "fraction of a second dropped");
         Check (TS.Verify (Fraction, Digest, Authority).Result = TS.Valid, "fractional token verifies");
      end;

      declare
         Plain : constant TS.Token := TS.Decode (Hex (CMS_Vectors.RSA_SHA256), Limits, Status);
      begin
         Check (not TS.Is_Present (Plain) and then Status = CryptoLib.ASN1.Errors.Invalid_Value,
                "a signature is not a time-stamp token");
      end;
   end Check_Timestamps;

   procedure Run_Check_CMS_Decode (Item : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Run_Check_CMS_Verify (Item : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Run_Check_CMS_Rejects (Item : in out AUnit.Test_Cases.Test_Case'Class);
   procedure Run_Check_Timestamps (Item : in out AUnit.Test_Cases.Test_Case'Class);

   procedure Run_Check_CMS_Decode (Item : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Item);
   begin
      Check_CMS_Decode;
   end Run_Check_CMS_Decode;

   procedure Run_Check_CMS_Verify (Item : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Item);
   begin
      Check_CMS_Verify;
   end Run_Check_CMS_Verify;

   procedure Run_Check_CMS_Rejects (Item : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Item);
   begin
      Check_CMS_Rejects;
   end Run_Check_CMS_Rejects;

   procedure Run_Check_Timestamps (Item : in out AUnit.Test_Cases.Test_Case'Class) is
      pragma Unreferenced (Item);
   begin
      Check_Timestamps;
   end Run_Check_Timestamps;

   overriding procedure Register_Tests (Item : in out Test_Case) is
      use AUnit.Test_Cases.Registration;
   begin
      Register_Routine (Item, Run_Check_CMS_Decode'Access, "cms decode");
      Register_Routine (Item, Run_Check_CMS_Verify'Access, "cms verify");
      Register_Routine (Item, Run_Check_CMS_Rejects'Access, "cms rejects");
      Register_Routine (Item, Run_Check_Timestamps'Access, "rfc 3161 timestamps");
   end Register_Tests;

   overriding function Name (Item : Test_Case) return AUnit.Message_String is
      pragma Unreferenced (Item);
   begin
      return AUnit.Format ("cryptolib CMS and time stamps");
   end Name;

end Tests_CMS;
