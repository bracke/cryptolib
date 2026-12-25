with Ada.Streams;

with CryptoLib.ASN1.DER;
with CryptoLib.ASN1.OIDs;
with CryptoLib.X509.Extensions;

package body CryptoLib.Timestamps is

   use type Ada.Streams.Stream_Element;
   use type Ada.Streams.Stream_Element_Offset;
   use type Ada.Streams.Stream_Element_Array;
   use type CryptoLib.ASN1.Errors.Decode_Status;
   use type CryptoLib.ASN1.Tag_Class;
   use type CryptoLib.CMS.Digest_Algorithm;
   use type CryptoLib.CMS.Verification_Result;

   package DER renames CryptoLib.ASN1.DER;
   package Errors renames CryptoLib.ASN1.Errors;
   package OIDs renames CryptoLib.ASN1.OIDs;
   package X509C renames CryptoLib.X509.Certificates;

   subtype Element is CryptoLib.ASN1.Element;

   Tag_Generalized_Time : constant := 24;

   Empty : constant Octets (1 .. 0) := [others => 0];

   --  Copy a field into its bounded store; one too long is refused.
   procedure Keep
     (Data   : Octets;
      Item   : Element;
      Store  : out Field;
      Length : out Natural;
      Status : in out Decode_Status)
   is
      Size : constant Offset := Item.Last - Item.First + 1;
   begin
      Store := [others => 0];
      Length := 0;
      if Size > Maximum_Field then
         Status := Errors.Size_Limit_Exceeded;
         return;
      end if;
      Length := Natural (Size);
      if Size > 0 then
         Store (1 .. Size) := Data (Item.First .. Item.Last);
      end if;
   end Keep;

   --  GeneralizedTime as RFC 3161 2.4.2 has it: YYYYMMDDhhmmss, an optional
   --  fraction of a second, and Z.
   procedure Read_Time
     (Data   : Octets;
      Item   : Element;
      Value  : out Certificate_Time;
      Status : out Decode_Status)
   is
      Text : constant Octets := Data (Item.First .. Item.Last);

      function Digit (At_Index : Offset) return Boolean is
        (Text (At_Index) in Character'Pos ('0') .. Character'Pos ('9'));

      function Number (From, Count : Offset) return Natural is
         Result : Natural := 0;
      begin
         for Index in From .. From + Count - 1 loop
            Result := Result * 10
              + Natural (Text (Index) - Character'Pos ('0'));
         end loop;
         return Result;
      end Number;

      Base : constant Offset := Text'First;
   begin
      Value := (others => <>);
      Status := Errors.Invalid_Value;
      if Text'Length < 15
        or else Text (Text'Last) /= Character'Pos ('Z')
      then
         return;
      end if;
      for Index in Base .. Base + 13 loop
         if not Digit (Index) then
            return;
         end if;
      end loop;
      if Text'Length > 15 then
         --  A fraction: a full stop, at least one digit, and no trailing
         --  zero (RFC 3161 2.4.2).
         if Text (Base + 14) /= Character'Pos ('.') or else Text'Length < 17
           or else Text (Text'Last - 1) = Character'Pos ('0')
         then
            return;
         end if;
         for Index in Base + 15 .. Text'Last - 1 loop
            if not Digit (Index) then
               return;
            end if;
         end loop;
      end if;

      Value :=
        (Year   => Number (Base, 4),
         Month  => Number (Base + 4, 2),
         Day    => Number (Base + 6, 2),
         Hour   => Number (Base + 8, 2),
         Minute => Number (Base + 10, 2),
         Second => Number (Base + 12, 2));
      if Value.Month not in 1 .. 12 or else Value.Day not in 1 .. 31
        or else Value.Hour > 23 or else Value.Minute > 59
        or else Value.Second > 60
      then
         Value := (others => <>);
         return;
      end if;
      Status := Errors.Ok;
   end Read_Time;

   procedure Read_TST_Info
     (Data   : Octets;
      Result : in out Token;
      Limits : Decode_Limits;
      Status : out Decode_Status)
   is
      Cursor   : Offset := Data'First;
      Outer    : Element;
      Item     : Element;
      Negative : Boolean;
   begin
      if Data'Length = 0 then
         Status := Errors.Truncated_Input;
         return;
      end if;
      DER.Read_Sequence (Data, Cursor, Data'Last, 0, Limits, Outer, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      if not DER.At_End (Cursor, Data'Last) then
         Status := Errors.Trailing_Data;
         return;
      end if;

      Cursor := Outer.First;
      declare
         Version : Natural;
      begin
         DER.Read_Small_Integer
           (Data, Cursor, Outer.Last, 1, Limits, Version, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         if Version /= 1 then
            Status := Errors.Invalid_Value;
            return;
         end if;
      end;

      DER.Read_Object_Identifier
        (Data, Cursor, Outer.Last, 1, Limits, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      Keep (Data, Item, Result.Policy, Result.Policy_Length, Status);

      --  MessageImprint
      declare
         Imprint_Seq, Algorithm, OID, Hashed : Element;
         Inner, Within : Offset;
      begin
         DER.Read_Sequence
           (Data, Cursor, Outer.Last, 1, Limits, Imprint_Seq, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Inner := Imprint_Seq.First;
         DER.Read_Sequence
           (Data, Inner, Imprint_Seq.Last, 2, Limits, Algorithm, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Within := Algorithm.First;
         DER.Read_Object_Identifier
           (Data, Within, Algorithm.Last, 3, Limits, OID, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Result.Imprint_Kind :=
           (if OIDs.Matches (Data, OID, OIDs.SHA1_Digest_Algorithm)
            then CryptoLib.CMS.SHA1
            elsif OIDs.Matches (Data, OID, OIDs.SHA256_Digest_Algorithm)
            then CryptoLib.CMS.SHA256
            elsif OIDs.Matches (Data, OID, OIDs.SHA384_Digest_Algorithm)
            then CryptoLib.CMS.SHA384
            elsif OIDs.Matches (Data, OID, OIDs.SHA512_Digest_Algorithm)
            then CryptoLib.CMS.SHA512
            else CryptoLib.CMS.Unknown_Digest);
         DER.Read_Octet_String
           (Data, Inner, Imprint_Seq.Last, 2, Limits, Hashed, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         if not DER.At_End (Inner, Imprint_Seq.Last) then
            Status := Errors.Trailing_Data;
            return;
         end if;
         Keep (Data, Hashed, Result.Imprint, Result.Imprint_Length, Status);
         if Status /= Errors.Ok then
            return;
         end if;
      end;

      DER.Read_Integer
        (Data, Cursor, Outer.Last, 1, Limits, Item, Negative, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      if Negative then
         Status := Errors.Invalid_Value;
         return;
      end if;
      Keep (Data, Item, Result.Serial, Result.Serial_Length, Status);
      if Status /= Errors.Ok then
         return;
      end if;

      DER.Read_Expected
        (Data, Cursor, Outer.Last, 1, Limits, CryptoLib.ASN1.Universal,
         Tag_Generalized_Time, False, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      Read_Time (Data, Item, Result.Time, Status);
      if Status /= Errors.Ok then
         return;
      end if;

      --  accuracy, ordering, nonce, tsa, extensions: only the nonce is kept;
      --  the others are read so that the structure is checked to its end.
      while not DER.At_End (Cursor, Outer.Last) loop
         DER.Read (Data, Cursor, Outer.Last, 1, Limits, Item, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         if Item.Class = CryptoLib.ASN1.Universal and then Item.Number = 2
           and then not Item.Constructed
         then
            Result.Has_Nonce := True;
            Keep (Data, Item, Result.Nonce, Result.Nonce_Length, Status);
            if Status /= Errors.Ok then
               return;
            end if;
         end if;
      end loop;
   end Read_TST_Info;

   function Decode
     (Data          : Octets;
      Limits        : Decode_Limits;
      Status        : out Decode_Status;
      Allow_Padding : Boolean := False) return Token
   is
      Signed : constant CryptoLib.CMS.Signed_Data :=
        CryptoLib.CMS.Decode (Data, Limits, Status, Allow_Padding);
      Failed : Token (0);
   begin
      if Status /= Errors.Ok then
         return Failed;
      end if;
      if CryptoLib.CMS.Content_Type (Signed) /= OIDs.TST_Info_Content
        or else not CryptoLib.CMS.Has_Content (Signed)
      then
         Status := Errors.Invalid_Value;
         return Failed;
      end if;

      declare
         Result : Token (Signed.Length);
      begin
         Result.Signed := Signed;
         Read_TST_Info (CryptoLib.CMS.Content (Signed), Result, Limits, Status);
         if Status /= Errors.Ok then
            return Failed;
         end if;
         Result.Present := True;
         return Result;
      end;
   end Decode;

   function Is_Present (Item : Token) return Boolean is (Item.Present);

   function Signed (Item : Token) return CryptoLib.CMS.Signed_Data is
     (Item.Signed);

   function Imprint_Algorithm
     (Item : Token) return CryptoLib.CMS.Digest_Algorithm
   is (Item.Imprint_Kind);

   function Part (Store : Field; Length : Natural) return Octets is
     (if Length = 0 then Empty else Store (1 .. Offset (Length)));

   function Imprint (Item : Token) return Octets is
     (Part (Item.Imprint, Item.Imprint_Length));

   function Generation_Time (Item : Token) return Certificate_Time is
     (Item.Time);

   function Serial_Number (Item : Token) return Octets is
     (Part (Item.Serial, Item.Serial_Length));

   function Policy (Item : Token) return Octets is
     (Part (Item.Policy, Item.Policy_Length));

   function Has_Nonce (Item : Token) return Boolean is (Item.Has_Nonce);

   function Nonce (Item : Token) return Octets is
     (Part (Item.Nonce, Item.Nonce_Length));

   --  RFC 3161 2.3: the authority's certificate has one extended key usage,
   --  time stamping, in a critical extension.
   function Time_Stamping_Only (Authority : Certificate) return Boolean is
      Index : constant Natural :=
        X509C.Find_Extension (Authority, OIDs.Extended_Key_Usage);
      Usage : constant CryptoLib.X509.Extensions.Extended_Key_Usage :=
        CryptoLib.X509.Extensions.Get_Extended_Key_Usage (Authority);
   begin
      return Index > 0
        and then X509C.Extension_Is_Critical (Authority, Index)
        and then Usage.Well_Formed and then Usage.Time_Stamping
        and then not (Usage.Any_Purpose or else Usage.Server_Auth
                      or else Usage.Client_Auth or else Usage.Code_Signing
                      or else Usage.Email_Protection
                      or else Usage.OCSP_Signing
                      or else Usage.Has_Unrecognised);
   end Time_Stamping_Only;

   function Verify
     (Item      : Token;
      Digest    : Octets;
      Authority : Certificate) return Verification
   is
   begin
      if not Item.Present or else not X509C.Is_Present (Authority) then
         return (Signature_Not_Valid, CryptoLib.CMS.Missing_Input);
      end if;
      if Item.Imprint_Kind = CryptoLib.CMS.Unknown_Digest
        or else Digest /= Imprint (Item)
      then
         return (Imprint_Mismatch, CryptoLib.CMS.Valid);
      end if;
      if not Time_Stamping_Only (Authority) then
         return (Not_Time_Stamping_Certificate, CryptoLib.CMS.Valid);
      end if;
      if CryptoLib.CMS.Signer_Count (Item.Signed) /= 1 then
         --  RFC 3161 2.4.2: one signer, the authority.
         return (Signature_Not_Valid, CryptoLib.CMS.Malformed_Signature);
      end if;

      declare
         Kind : constant CryptoLib.CMS.Digest_Algorithm :=
           CryptoLib.CMS.Signer_Digest (Item.Signed, 1);
         Outcome : constant CryptoLib.CMS.Verification_Result :=
           CryptoLib.CMS.Verify_Signer
             (Item.Signed, 1,
              CryptoLib.CMS.Digest_Of (Kind, CryptoLib.CMS.Content (Item.Signed)),
              Authority);
      begin
         if Outcome = CryptoLib.CMS.Valid then
            return (Valid, Outcome);
         end if;
         return (Signature_Not_Valid, Outcome);
      end;
   end Verify;

end CryptoLib.Timestamps;
