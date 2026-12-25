with Ada.Streams;

with CryptoLib.ASN1.OIDs;
with CryptoLib.Hashes;
with CryptoLib.RSA;
with CryptoLib.X509.Extensions;
with CryptoLib.X509.Signatures;
with CryptoLib.X509.Times;

package body CryptoLib.CMS is

   use type Ada.Streams.Stream_Element;
   use type Ada.Streams.Stream_Element_Offset;
   use type Ada.Streams.Stream_Element_Array;
   use type CryptoLib.ASN1.Errors.Decode_Status;
   use type CryptoLib.ASN1.Tag_Class;
   use type CryptoLib.X509.Public_Key_Algorithm;
   use type CryptoLib.X509.Signatures.Verification_Result;

   package Errors renames CryptoLib.ASN1.Errors;
   package OIDs renames CryptoLib.ASN1.OIDs;
   package X509C renames CryptoLib.X509.Certificates;
   package X509S renames CryptoLib.X509.Signatures;

   subtype Element is CryptoLib.ASN1.Element;

   Tag_Integer      : constant := 2;
   Tag_Octet_String : constant := 4;
   Tag_OID          : constant := 6;
   Tag_Sequence     : constant := 16;
   Tag_Set          : constant := 17;

   Empty : constant Octets (1 .. 0) := [others => 0];

   function Result_Image (Result : Verification_Result) return String is
     (case Result is
         when Valid                 => "valid",
         when Digest_Mismatch       => "digest mismatch",
         when Content_Type_Mismatch => "content type mismatch",
         when Invalid_Signature     => "invalid signature",
         when Algorithm_Mismatch    => "algorithm mismatch",
         when Unsupported_Algorithm => "unsupported algorithm",
         when Malformed_Signature   => "malformed signature",
         when Missing_Input         => "missing input");

   ---------------------------------------------------------------------------
   --  A BER reader, bounded as the DER reader is.
   --
   --  Read leaves Item.First .. Item.Last at the content and Position past the
   --  whole element, which for the indefinite form is past its end-of-contents
   --  octets. The indefinite form is admitted only for constructed elements,
   --  and its extent is found by reading every element inside it, at one more
   --  level of depth each, so a structure built to be deep is refused at the
   --  caller's limit rather than followed.
   ---------------------------------------------------------------------------

   procedure Read
     (Data     : Octets;
      Position : in out Offset;
      Last     : Offset;
      Depth    : Natural;
      Limits   : Decode_Limits;
      Item     : out Element;
      Status   : out Decode_Status)
   is
      Cursor : Offset := Position;
      First_Octet : Ada.Streams.Stream_Element;
      Length_Octet : Ada.Streams.Stream_Element;
   begin
      Item := (others => <>);
      if Depth > Limits.Maximum_Nesting_Depth then
         Status := Errors.Excessive_Nesting;
         return;
      end if;
      if Cursor > Last or else Last > Data'Last then
         Status := Errors.Truncated_Input;
         return;
      end if;

      First_Octet := Data (Cursor);
      Item.Header_First := Cursor;
      Item.Class :=
        (case First_Octet / 16#40# is
            when 0      => CryptoLib.ASN1.Universal,
            when 1      => CryptoLib.ASN1.Application,
            when 2      => CryptoLib.ASN1.Context_Specific,
            when others => CryptoLib.ASN1.Private_Class);
      Item.Constructed := (First_Octet and 16#20#) /= 0;
      if (First_Octet and 16#1F#) = 16#1F# then
         --  The high tag-number form: nothing in CMS uses it.
         Status := Errors.Unsupported_Encoding;
         return;
      end if;
      Item.Number := Natural (First_Octet and 16#1F#);
      Cursor := Cursor + 1;

      if Cursor > Last then
         Status := Errors.Truncated_Input;
         return;
      end if;
      Length_Octet := Data (Cursor);
      Cursor := Cursor + 1;

      if Length_Octet = 16#80# then
         if not Item.Constructed then
            Status := Errors.Invalid_Length;
            return;
         end if;
         Item.First := Cursor;
         declare
            Inner : Element;
            Count : Natural := 0;
         begin
            loop
               if Cursor + 1 > Last then
                  Status := Errors.Truncated_Input;
                  return;
               end if;
               exit when Data (Cursor) = 0 and then Data (Cursor + 1) = 0;
               Count := Count + 1;
               if Count > Limits.Maximum_Sequence_Items then
                  Status := Errors.Size_Limit_Exceeded;
                  return;
               end if;
               Read (Data, Cursor, Last, Depth + 1, Limits, Inner, Status);
               if Status /= Errors.Ok then
                  return;
               end if;
            end loop;
         end;
         Item.Last := Cursor - 1;
         Position := Cursor + 2;
         Status := Errors.Ok;
         return;
      end if;

      declare
         Length : Offset := 0;
      begin
         if Length_Octet < 16#80# then
            Length := Offset (Length_Octet);
         else
            declare
               Count : constant Offset := Offset (Length_Octet and 16#7F#);
            begin
               if Count > 4 then
                  Status := Errors.Invalid_Length;
                  return;
               end if;
               if Cursor + Count - 1 > Last then
                  Status := Errors.Truncated_Input;
                  return;
               end if;
               for Index in 0 .. Count - 1 loop
                  Length := Length * 256 + Offset (Data (Cursor + Index));
                  if Length > Offset (Limits.Maximum_Input_Size) then
                     Status := Errors.Size_Limit_Exceeded;
                     return;
                  end if;
               end loop;
               Cursor := Cursor + Count;
            end;
         end if;

         if Length > Last - Cursor + 1 then
            Status := Errors.Truncated_Input;
            return;
         end if;
         Item.First := Cursor;
         Item.Last := Cursor + Length - 1;
         Position := Cursor + Length;
         Status := Errors.Ok;
      end;
   end Read;

   function Is_Tag
     (Item : Element; Class : CryptoLib.ASN1.Tag_Class; Number : Natural;
      Constructed : Boolean) return Boolean
   is (Item.Class = Class and then Item.Number = Number
       and then Item.Constructed = Constructed);

   function Universal
     (Item : Element; Number : Natural; Constructed : Boolean) return Boolean
   is (Is_Tag (Item, CryptoLib.ASN1.Universal, Number, Constructed));

   --  Read one element and require its tag, so that every step of the parse
   --  says what it expects.
   procedure Expect
     (Data        : Octets;
      Position    : in out Offset;
      Last        : Offset;
      Depth       : Natural;
      Limits      : Decode_Limits;
      Class       : CryptoLib.ASN1.Tag_Class;
      Number      : Natural;
      Constructed : Boolean;
      Item        : out Element;
      Status      : out Decode_Status)
   is
      Start : constant Offset := Position;
   begin
      Read (Data, Position, Last, Depth, Limits, Item, Status);
      if Status = Errors.Ok
        and then not Is_Tag (Item, Class, Number, Constructed)
      then
         Position := Start;
         Status := Errors.Invalid_Tag;
      end if;
   end Expect;

   function Content_Span (Item : Element) return Span is
     (First => Item.First, Last => Item.Last);

   --  The whole element, header included. For a definite-length element this
   --  is its encoding; DER content is always definite.
   function Whole_Span (Item : Element; After : Offset) return Span is
     (First => Item.Header_First, Last => After - 1);

   function Bytes (Item : Signed_Data; Part : Span) return Octets is
     (if Part.Last < Part.First then Empty
      else Item.Data (Part.First .. Part.Last));

   function Same (Data : Octets; Part : Span; Identifier : Octets) return Boolean is
     (Part.Last - Part.First + 1 = Identifier'Length
      and then Data (Part.First .. Part.Last) = Identifier);

   function Digest_From (Data : Octets; OID : Span) return Digest_Algorithm is
     (if Same (Data, OID, OIDs.SHA1_Digest_Algorithm) then SHA1
      elsif Same (Data, OID, OIDs.SHA256_Digest_Algorithm) then SHA256
      elsif Same (Data, OID, OIDs.SHA384_Digest_Algorithm) then SHA384
      elsif Same (Data, OID, OIDs.SHA512_Digest_Algorithm) then SHA512
      else Unknown_Digest);

   function Digest_Length (Kind : Digest_Algorithm) return Natural is
     (case Kind is
         when SHA1           => 20,
         when SHA256         => 32,
         when SHA384         => 48,
         when SHA512         => 64,
         when Unknown_Digest => 0);

   function Digest_Of (Kind : Digest_Algorithm; Data : Octets) return Octets is
   begin
      case Kind is
         when SHA1           => return Octets (CryptoLib.Hashes.SHA1 (Data));
         when SHA256         => return Octets (CryptoLib.Hashes.SHA256 (Data));
         when SHA384         => return Octets (CryptoLib.Hashes.SHA384 (Data));
         when SHA512         => return Octets (CryptoLib.Hashes.SHA512 (Data));
         when Unknown_Digest => return Empty;
      end case;
   end Digest_Of;

   --  An AlgorithmIdentifier: its OID's content and, when present, its
   --  parameters' whole encoding.
   procedure Read_Algorithm
     (Data       : Octets;
      Position   : in out Offset;
      Last       : Offset;
      Depth      : Natural;
      Limits     : Decode_Limits;
      OID        : out Span;
      Parameters : out Span;
      Status     : out Decode_Status)
   is
      Outer  : Element;
      Item   : Element;
      Cursor : Offset;
   begin
      OID := (others => <>);
      Parameters := (others => <>);
      Expect (Data, Position, Last, Depth, Limits, CryptoLib.ASN1.Universal,
              Tag_Sequence, True, Outer, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      Cursor := Outer.First;
      Expect (Data, Cursor, Outer.Last, Depth + 1, Limits,
              CryptoLib.ASN1.Universal, Tag_OID, False, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      OID := Content_Span (Item);
      if Cursor <= Outer.Last then
         Read (Data, Cursor, Outer.Last, Depth + 1, Limits, Item, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Parameters := Whole_Span (Item, Cursor);
         if Cursor <= Outer.Last then
            Status := Errors.Trailing_Data;
         end if;
      end if;
   end Read_Algorithm;

   --  Find an attribute among a SET OF Attribute: the first value's whole
   --  encoding, or an empty span.
   function Find_Attribute
     (Data       : Octets;
      Attributes : Span;
      Identifier : Octets) return Span
   is
      Limits : constant Decode_Limits := CryptoLib.ASN1.Default_Limits;
      Cursor : Offset := Attributes.First;
      Status : Decode_Status;
      Outer, OID, Values, Value : Element;
      Inner  : Offset;
   begin
      while Cursor <= Attributes.Last loop
         Expect (Data, Cursor, Attributes.Last, 0, Limits,
                 CryptoLib.ASN1.Universal, Tag_Sequence, True, Outer, Status);
         exit when Status /= Errors.Ok;
         Inner := Outer.First;
         Expect (Data, Inner, Outer.Last, 1, Limits, CryptoLib.ASN1.Universal,
                 Tag_OID, False, OID, Status);
         exit when Status /= Errors.Ok;
         if Same (Data, Content_Span (OID), Identifier) then
            Expect (Data, Inner, Outer.Last, 1, Limits,
                    CryptoLib.ASN1.Universal, Tag_Set, True, Values, Status);
            exit when Status /= Errors.Ok;
            Inner := Values.First;
            Read (Data, Inner, Values.Last, 2, Limits, Value, Status);
            exit when Status /= Errors.Ok;
            return Whole_Span (Value, Inner);
         end if;
      end loop;
      return (others => <>);
   end Find_Attribute;

   --  Check a signer's signed attributes and record the ones verification
   --  needs. Every attribute is a type and a non-empty SET of values; no type
   --  appears twice; messageDigest and contentType, which RFC 5652 requires
   --  whenever there are signed attributes, have exactly one value each.
   procedure Read_Signed_Attributes
     (Data   : Octets;
      Set    : Element;
      Depth  : Natural;
      Limits : Decode_Limits;
      Signer : in out Signer_Record;
      Status : out Decode_Status)
   is
      Seen   : Span_Array (1 .. 64);
      Count  : Natural := 0;
      Cursor : Offset := Set.First;
      Outer, OID, Values, Value : Element;
      Inner, Inside : Offset;
   begin
      Status := Errors.Ok;
      while Cursor <= Set.Last loop
         Expect (Data, Cursor, Set.Last, Depth, Limits,
                 CryptoLib.ASN1.Universal, Tag_Sequence, True, Outer, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Inner := Outer.First;
         Expect (Data, Inner, Outer.Last, Depth + 1, Limits,
                 CryptoLib.ASN1.Universal, Tag_OID, False, OID, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         for Index in 1 .. Count loop
            if Same (Data, Seen (Index), Data (OID.First .. OID.Last)) then
               Status := Errors.Invalid_Value;
               return;
            end if;
         end loop;
         if Count = Seen'Last then
            Status := Errors.Size_Limit_Exceeded;
            return;
         end if;
         Count := Count + 1;
         Seen (Count) := Content_Span (OID);

         Expect (Data, Inner, Outer.Last, Depth + 1, Limits,
                 CryptoLib.ASN1.Universal, Tag_Set, True, Values, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         if Inner <= Outer.Last or else Values.Last < Values.First then
            Status := Errors.Invalid_Value;
            return;
         end if;

         Inside := Values.First;
         Read (Data, Inside, Values.Last, Depth + 2, Limits, Value, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         declare
            Single : constant Boolean := Inside > Values.Last;
         begin
            if Same (Data, Content_Span (OID), OIDs.Message_Digest_Attribute)
            then
               if not Single
                 or else not Universal (Value, Tag_Octet_String, False)
               then
                  Status := Errors.Invalid_Value;
                  return;
               end if;
               Signer.Message_Digest := Content_Span (Value);
            elsif Same (Data, Content_Span (OID), OIDs.Content_Type_Attribute)
            then
               if not Single or else not Universal (Value, Tag_OID, False) then
                  Status := Errors.Invalid_Value;
                  return;
               end if;
               Signer.Content_Type := Content_Span (Value);
            elsif Same (Data, Content_Span (OID), OIDs.Signing_Time_Attribute)
            then
               declare
                  At_Time : Offset := Value.Header_First;
               begin
                  CryptoLib.X509.Times.Read
                    (Data, At_Time, Values.Last, Depth + 2, Limits,
                     Signer.Time, Status);
                  if Status /= Errors.Ok or else not Single then
                     Status := Errors.Invalid_Value;
                     return;
                  end if;
                  Signer.Has_Time := True;
               end;
            end if;
         end;
      end loop;
   end Read_Signed_Attributes;

   procedure Read_Signer
     (Data   : Octets;
      Outer  : Element;
      Depth  : Natural;
      Limits : Decode_Limits;
      Signer : out Signer_Record;
      Status : out Decode_Status)
   is
      Cursor : Offset := Outer.First;
      Item   : Element;
      Ignore : Span;
      Has_Digest : Boolean := False;
   begin
      Signer := (others => <>);
      Expect (Data, Cursor, Outer.Last, Depth, Limits,
              CryptoLib.ASN1.Universal, Tag_Integer, False, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;

      Read (Data, Cursor, Outer.Last, Depth, Limits, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      if Universal (Item, Tag_Sequence, True) then
         declare
            Inner  : Offset := Item.First;
            Name   : Element;
            Serial : Element;
         begin
            Expect (Data, Inner, Item.Last, Depth + 1, Limits,
                    CryptoLib.ASN1.Universal, Tag_Sequence, True, Name, Status);
            if Status /= Errors.Ok then
               return;
            end if;
            Signer.Issuer := Whole_Span (Name, Inner);
            Expect (Data, Inner, Item.Last, Depth + 1, Limits,
                    CryptoLib.ASN1.Universal, Tag_Integer, False, Serial,
                    Status);
            if Status /= Errors.Ok then
               return;
            end if;
            if Inner <= Item.Last then
               Status := Errors.Trailing_Data;
               return;
            end if;
            Signer.Kind := Issuer_And_Serial;
            Signer.Serial := Content_Span (Serial);
         end;
      elsif Is_Tag (Item, CryptoLib.ASN1.Context_Specific, 0, False) then
         Signer.Kind := Key_Identifier;
         Signer.Key_Id := Content_Span (Item);
      else
         Status := Errors.Invalid_Tag;
         return;
      end if;

      declare
         OID : Span;
      begin
         Read_Algorithm (Data, Cursor, Outer.Last, Depth, Limits, OID, Ignore,
                         Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Signer.Digest := Digest_From (Data, OID);
      end;

      Read (Data, Cursor, Outer.Last, Depth, Limits, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      if Is_Tag (Item, CryptoLib.ASN1.Context_Specific, 0, True) then
         --  What is signed is the DER SET these attributes are; a BER
         --  encoding of them is not that, and is refused.
         if Data (Item.Header_First + 1) = 16#80# then
            Status := Errors.Non_Canonical_DER;
            return;
         end if;
         Signer.Signed_Attrs := Whole_Span (Item, Cursor);
         Read_Signed_Attributes (Data, Item, Depth + 1, Limits, Signer,
                                 Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Has_Digest := Signer.Message_Digest.Last >= Signer.Message_Digest.First;
         if not Has_Digest
           or else Signer.Content_Type.Last < Signer.Content_Type.First
         then
            Status := Errors.Invalid_Value;
            return;
         end if;
         Read (Data, Cursor, Outer.Last, Depth, Limits, Item, Status);
         if Status /= Errors.Ok then
            return;
         end if;
      end if;

      if not Universal (Item, Tag_Sequence, True) then
         Status := Errors.Invalid_Tag;
         return;
      end if;
      declare
         Back : Offset := Item.Header_First;
      begin
         Read_Algorithm (Data, Back, Outer.Last, Depth, Limits,
                         Signer.Signature_OID, Signer.Signature_Parms, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Cursor := Back;
      end;

      Expect (Data, Cursor, Outer.Last, Depth, Limits,
              CryptoLib.ASN1.Universal, Tag_Octet_String, False, Item, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      Signer.Signature := Content_Span (Item);

      if Cursor <= Outer.Last then
         Expect (Data, Cursor, Outer.Last, Depth, Limits,
                 CryptoLib.ASN1.Context_Specific, 1, True, Item, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Signer.Unsigned_Attrs := Content_Span (Item);
      end if;
      if Cursor <= Outer.Last then
         Status := Errors.Trailing_Data;
      end if;
   end Read_Signer;

   procedure Read_Signed_Data
     (Item   : in out Signed_Data;
      Outer  : Element;
      Limits : Decode_Limits;
      Status : out Decode_Status)
   is
      Data   : Octets renames Item.Data;
      Cursor : Offset := Outer.First;
      Part   : Element;
      Depth  : constant Natural := 3;
   begin
      Expect (Data, Cursor, Outer.Last, Depth, Limits,
              CryptoLib.ASN1.Universal, Tag_Integer, False, Part, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      Expect (Data, Cursor, Outer.Last, Depth, Limits,
              CryptoLib.ASN1.Universal, Tag_Set, True, Part, Status);
      if Status /= Errors.Ok then
         return;
      end if;

      --  EncapsulatedContentInfo
      Expect (Data, Cursor, Outer.Last, Depth, Limits,
              CryptoLib.ASN1.Universal, Tag_Sequence, True, Part, Status);
      if Status /= Errors.Ok then
         return;
      end if;
      declare
         Inner : Offset := Part.First;
         OID, Wrapper, Value : Element;
      begin
         Expect (Data, Inner, Part.Last, Depth + 1, Limits,
                 CryptoLib.ASN1.Universal, Tag_OID, False, OID, Status);
         if Status /= Errors.Ok then
            return;
         end if;
         Item.Content_OID := Content_Span (OID);
         if Inner <= Part.Last then
            Expect (Data, Inner, Part.Last, Depth + 1, Limits,
                    CryptoLib.ASN1.Context_Specific, 0, True, Wrapper, Status);
            if Status /= Errors.Ok then
               return;
            end if;
            declare
               Within : Offset := Wrapper.First;
            begin
               Read (Data, Within, Wrapper.Last, Depth + 2, Limits, Value,
                     Status);
               if Status /= Errors.Ok then
                  return;
               end if;
               if Universal (Value, Tag_Octet_String, True) then
                  --  A constructed OCTET STRING, as a streaming signer
                  --  writes attached content: primitive pieces, one level.
                  declare
                     Piece_At : Offset := Value.First;
                     Piece    : Element;
                  begin
                     while Piece_At <= Value.Last loop
                        Expect (Data, Piece_At, Value.Last, Depth + 3, Limits,
                                CryptoLib.ASN1.Universal, Tag_Octet_String,
                                False, Piece, Status);
                        if Status /= Errors.Ok then
                           return;
                        end if;
                        if Item.Pieces = Maximum_Content_Fragments then
                           Status := Errors.Size_Limit_Exceeded;
                           return;
                        end if;
                        Item.Pieces := Item.Pieces + 1;
                        Item.Fragments (Item.Pieces) := Content_Span (Piece);
                     end loop;
                  end;
               elsif not Universal (Value, Tag_Octet_String, False) then
                  Status := Errors.Invalid_Tag;
                  return;
               end if;
               if Within <= Wrapper.Last then
                  Status := Errors.Trailing_Data;
                  return;
               end if;
            end;
            Item.Has_Content := True;
            Item.Content := Content_Span (Value);
         end if;
         if Inner <= Part.Last then
            Status := Errors.Trailing_Data;
            return;
         end if;
      end;

      Read (Data, Cursor, Outer.Last, Depth, Limits, Part, Status);
      if Status /= Errors.Ok then
         return;
      end if;

      if Is_Tag (Part, CryptoLib.ASN1.Context_Specific, 0, True) then
         declare
            Inner : Offset := Part.First;
            Choice : Element;
         begin
            while Inner <= Part.Last loop
               Read (Data, Inner, Part.Last, Depth + 1, Limits, Choice,
                     Status);
               if Status /= Errors.Ok then
                  return;
               end if;
               --  Only plain certificates; the other CertificateChoices are
               --  obsolete or attribute certificates, and are passed over.
               if Universal (Choice, Tag_Sequence, True) then
                  if Item.Cert_Count = Maximum_Certificates then
                     Status := Errors.Size_Limit_Exceeded;
                     return;
                  end if;
                  Item.Cert_Count := Item.Cert_Count + 1;
                  Item.Certificates (Item.Cert_Count) :=
                    Whole_Span (Choice, Inner);
               end if;
            end loop;
         end;
         Read (Data, Cursor, Outer.Last, Depth, Limits, Part, Status);
         if Status /= Errors.Ok then
            return;
         end if;
      end if;

      if Is_Tag (Part, CryptoLib.ASN1.Context_Specific, 1, True) then
         declare
            Inner : Offset := Part.First;
            Choice : Element;
         begin
            while Inner <= Part.Last loop
               Read (Data, Inner, Part.Last, Depth + 1, Limits, Choice,
                     Status);
               if Status /= Errors.Ok then
                  return;
               end if;
               if Universal (Choice, Tag_Sequence, True) then
                  if Item.CRL_Count = Maximum_CRLs then
                     Status := Errors.Size_Limit_Exceeded;
                     return;
                  end if;
                  Item.CRL_Count := Item.CRL_Count + 1;
                  Item.CRLs (Item.CRL_Count) := Whole_Span (Choice, Inner);
               end if;
            end loop;
         end;
         Read (Data, Cursor, Outer.Last, Depth, Limits, Part, Status);
         if Status /= Errors.Ok then
            return;
         end if;
      end if;

      if not Universal (Part, Tag_Set, True) then
         Status := Errors.Invalid_Tag;
         return;
      end if;
      declare
         Inner  : Offset := Part.First;
         Signer : Element;
      begin
         while Inner <= Part.Last loop
            Expect (Data, Inner, Part.Last, Depth + 1, Limits,
                    CryptoLib.ASN1.Universal, Tag_Sequence, True, Signer,
                    Status);
            if Status /= Errors.Ok then
               return;
            end if;
            if Item.Signer_Count = Maximum_Signers then
               Status := Errors.Size_Limit_Exceeded;
               return;
            end if;
            Item.Signer_Count := Item.Signer_Count + 1;
            Read_Signer (Data, Signer, Depth + 2, Limits,
                         Item.Signers (Item.Signer_Count), Status);
            if Status /= Errors.Ok then
               return;
            end if;
         end loop;
      end;

      if Cursor <= Outer.Last then
         Status := Errors.Trailing_Data;
      end if;
   end Read_Signed_Data;

   function Decode
     (Data          : Octets;
      Limits        : Decode_Limits;
      Status        : out Decode_Status;
      Allow_Padding : Boolean := False) return Signed_Data
   is
      Failed : Signed_Data (0);
   begin
      if Data'Length = 0 then
         Status := Errors.Truncated_Input;
         return Failed;
      end if;
      if Data'Length > Limits.Maximum_Input_Size then
         Status := Errors.Size_Limit_Exceeded;
         return Failed;
      end if;

      declare
         Result : Signed_Data (Data'Length);
         Cursor : Offset := 1;
         Outer, OID, Wrapper, Inner : Element;
      begin
         Result.Data := Data;
         Expect (Result.Data, Cursor, Result.Data'Last, 0, Limits,
                 CryptoLib.ASN1.Universal, Tag_Sequence, True, Outer, Status);
         if Status /= Errors.Ok then
            return Failed;
         end if;
         for Index in Cursor .. Result.Data'Last loop
            if not Allow_Padding or else Result.Data (Index) /= 0 then
               Status := Errors.Trailing_Data;
               return Failed;
            end if;
         end loop;

         Cursor := Outer.First;
         Expect (Result.Data, Cursor, Outer.Last, 1, Limits,
                 CryptoLib.ASN1.Universal, Tag_OID, False, OID, Status);
         if Status /= Errors.Ok then
            return Failed;
         end if;
         if not Same (Result.Data, Content_Span (OID), OIDs.PKCS7_Signed_Data)
         then
            Status := Errors.Invalid_Value;
            return Failed;
         end if;
         Expect (Result.Data, Cursor, Outer.Last, 1, Limits,
                 CryptoLib.ASN1.Context_Specific, 0, True, Wrapper, Status);
         if Status /= Errors.Ok then
            return Failed;
         end if;
         if Cursor <= Outer.Last then
            Status := Errors.Trailing_Data;
            return Failed;
         end if;
         Cursor := Wrapper.First;
         Expect (Result.Data, Cursor, Wrapper.Last, 2, Limits,
                 CryptoLib.ASN1.Universal, Tag_Sequence, True, Inner, Status);
         if Status /= Errors.Ok then
            return Failed;
         end if;
         if Cursor <= Wrapper.Last then
            Status := Errors.Trailing_Data;
            return Failed;
         end if;

         Read_Signed_Data (Result, Inner, Limits, Status);
         if Status /= Errors.Ok then
            return Failed;
         end if;
         if Result.Signer_Count = 0 then
            --  A SignedData with nobody's signature on it (a "degenerate"
            --  certificate bag) is not something to verify.
            Status := Errors.Invalid_Value;
            return Failed;
         end if;
         Result.Present := True;
         return Result;
      end;
   end Decode;

   function Is_Present (Item : Signed_Data) return Boolean is (Item.Present);

   function Content_Type (Item : Signed_Data) return Octets is
     (Bytes (Item, Item.Content_OID));

   function Has_Content (Item : Signed_Data) return Boolean is
     (Item.Has_Content);

   function Content (Item : Signed_Data) return Octets is
   begin
      if not Item.Has_Content then
         return Empty;
      elsif Item.Pieces = 0 then
         return Bytes (Item, Item.Content);
      end if;
      declare
         Total : Offset := 0;
      begin
         for Index in 1 .. Item.Pieces loop
            Total := Total + (Item.Fragments (Index).Last - Item.Fragments (Index).First + 1);
         end loop;
         declare
            Result : Octets (1 .. Total);
            Next   : Offset := 1;
         begin
            for Index in 1 .. Item.Pieces loop
               declare
                  Piece : constant Octets := Bytes (Item, Item.Fragments (Index));
               begin
                  Result (Next .. Next + Piece'Length - 1) := Piece;
                  Next := Next + Piece'Length;
               end;
            end loop;
            return Result;
         end;
      end;
   end Content;

   function Certificate_Count (Item : Signed_Data) return Natural is
     (Item.Cert_Count);

   function Certificate_Bytes
     (Item : Signed_Data; Index : Positive) return Octets
   is (if Index > Item.Cert_Count then Empty
       else Bytes (Item, Item.Certificates (Index)));

   function CRL_Count (Item : Signed_Data) return Natural is (Item.CRL_Count);

   function CRL_Bytes (Item : Signed_Data; Index : Positive) return Octets is
     (if Index > Item.CRL_Count then Empty else Bytes (Item, Item.CRLs (Index)));

   function Signer_Count (Item : Signed_Data) return Natural is
     (Item.Signer_Count);

   function Signer (Item : Signed_Data; Index : Positive) return Signer_Record is
     (if Index > Item.Signer_Count then (others => <>)
      else Item.Signers (Index));

   function Signer_Kind
     (Item : Signed_Data; Index : Positive) return Signer_Identifier_Kind
   is (Signer (Item, Index).Kind);

   function Signer_Issuer (Item : Signed_Data; Index : Positive) return Octets
   is (Bytes (Item, Signer (Item, Index).Issuer));

   function Signer_Serial (Item : Signed_Data; Index : Positive) return Octets
   is (Bytes (Item, Signer (Item, Index).Serial));

   function Signer_Key_Identifier
     (Item : Signed_Data; Index : Positive) return Octets
   is (Bytes (Item, Signer (Item, Index).Key_Id));

   function Signer_Digest
     (Item : Signed_Data; Index : Positive) return Digest_Algorithm
   is (Signer (Item, Index).Digest);

   function Signer_Signature_Algorithm
     (Item : Signed_Data; Index : Positive) return Octets
   is (Bytes (Item, Signer (Item, Index).Signature_OID));

   function Has_Signed_Attributes
     (Item : Signed_Data; Index : Positive) return Boolean
   is (Index <= Item.Signer_Count
       and then Item.Signers (Index).Signed_Attrs.Last
                >= Item.Signers (Index).Signed_Attrs.First);

   function Signed_Attribute
     (Item : Signed_Data; Index : Positive; Identifier : Octets) return Octets
   is
   begin
      if not Has_Signed_Attributes (Item, Index) then
         return Empty;
      end if;
      declare
         Whole : constant Span := Item.Signers (Index).Signed_Attrs;
         Cursor : Offset := Whole.First;
         Set : Element;
         Status : Decode_Status;
      begin
         Read (Item.Data, Cursor, Whole.Last, 0, CryptoLib.ASN1.Default_Limits,
               Set, Status);
         if Status /= Errors.Ok then
            return Empty;
         end if;
         return Bytes
           (Item, Find_Attribute (Item.Data, Content_Span (Set), Identifier));
      end;
   end Signed_Attribute;

   function Unsigned_Attribute
     (Item : Signed_Data; Index : Positive; Identifier : Octets) return Octets
   is (if Index > Item.Signer_Count then Empty
       else Bytes
         (Item,
          Find_Attribute
            (Item.Data, Item.Signers (Index).Unsigned_Attrs, Identifier)));

   function Message_Digest
     (Item : Signed_Data; Index : Positive) return Octets
   is (Bytes (Item, Signer (Item, Index).Message_Digest));

   function Has_Signing_Time
     (Item : Signed_Data; Index : Positive) return Boolean
   is (Signer (Item, Index).Has_Time);

   function Signing_Time
     (Item : Signed_Data; Index : Positive) return Certificate_Time
   is (Signer (Item, Index).Time);

   function Signature_Value
     (Item : Signed_Data; Index : Positive) return Octets
   is (Bytes (Item, Signer (Item, Index).Signature));

   function Matches_Signer
     (Item      : Signed_Data;
      Index     : Positive;
      Candidate : Certificate) return Boolean
   is
   begin
      if Index > Item.Signer_Count or else not X509C.Is_Present (Candidate)
      then
         return False;
      end if;
      case Item.Signers (Index).Kind is
         when Issuer_And_Serial =>
            return X509C.Issuer_Bytes (Candidate) = Signer_Issuer (Item, Index)
              and then X509C.Serial_Number (Candidate)
                       = Signer_Serial (Item, Index);
         when Key_Identifier =>
            declare
               Key : constant Octets :=
                 CryptoLib.X509.Extensions.Subject_Key_Identifier (Candidate);
            begin
               return Key'Length > 0
                 and then Key = Signer_Key_Identifier (Item, Index);
            end;
      end case;
   end Matches_Signer;

   function Find_Signer_Certificate
     (Item : Signed_Data; Index : Positive) return Natural
   is
   begin
      for Position in 1 .. Item.Cert_Count loop
         declare
            Status : Decode_Status;
            Candidate : constant Certificate :=
              X509C.Decode_DER
                (Certificate_Bytes (Item, Position),
                 CryptoLib.ASN1.Default_Limits, Status);
         begin
            if Status = Errors.Ok and then Matches_Signer (Item, Index, Candidate)
            then
               return Position;
            end if;
         end;
      end loop;
      return 0;
   end Find_Signer_Certificate;

   ---------------------------------------------------------------------------
   --  Verification
   ---------------------------------------------------------------------------

   type Scheme is (PKCS1, ECDSA, PSS, EdDSA, Unknown);

   --  What a signature algorithm identifier asks for, and the digest it names
   --  where it names one (a bare rsaEncryption or ecPublicKey names none and
   --  takes the signer's).
   procedure Classify
     (Data   : Octets;
      OID    : Span;
      Kind   : out Scheme;
      Digest : out Digest_Algorithm)
   is
   begin
      Digest := Unknown_Digest;
      Kind := Unknown;
      if Same (Data, OID, OIDs.RSA_Encryption) then
         Kind := PKCS1;
      elsif Same (Data, OID, OIDs.SHA1_With_RSA) then
         Kind := PKCS1;
         Digest := SHA1;
      elsif Same (Data, OID, OIDs.SHA256_With_RSA) then
         Kind := PKCS1;
         Digest := SHA256;
      elsif Same (Data, OID, OIDs.SHA384_With_RSA) then
         Kind := PKCS1;
         Digest := SHA384;
      elsif Same (Data, OID, OIDs.SHA512_With_RSA) then
         Kind := PKCS1;
         Digest := SHA512;
      elsif Same (Data, OID, OIDs.EC_Public_Key) then
         Kind := ECDSA;
      elsif Same (Data, OID, OIDs.ECDSA_With_SHA1) then
         Kind := ECDSA;
         Digest := SHA1;
      elsif Same (Data, OID, OIDs.ECDSA_With_SHA256) then
         Kind := ECDSA;
         Digest := SHA256;
      elsif Same (Data, OID, OIDs.ECDSA_With_SHA384) then
         Kind := ECDSA;
         Digest := SHA384;
      elsif Same (Data, OID, OIDs.ECDSA_With_SHA512) then
         Kind := ECDSA;
         Digest := SHA512;
      elsif Same (Data, OID, OIDs.RSASSA_PSS) then
         Kind := PSS;
      elsif Same (Data, OID, OIDs.Ed25519) then
         --  RFC 8419 3.1: with signed attributes, Ed25519 uses SHA-512.
         Kind := EdDSA;
         Digest := SHA512;
      end if;
   end Classify;

   function Map (Result : X509S.Verification_Result) return Verification_Result
   is (case Result is
          when X509S.Valid                 => Valid,
          when X509S.Invalid_Signature     => Invalid_Signature,
          when X509S.Algorithm_Mismatch    => Algorithm_Mismatch,
          when X509S.Unsupported_Algorithm => Unsupported_Algorithm,
          when X509S.Malformed_Signature   => Malformed_Signature,
          when X509S.Missing_Input         => Missing_Input);

   function Verify_Signer
     (Item           : Signed_Data;
      Index          : Positive;
      Content_Digest : Octets;
      Signer         : Certificate) return Verification_Result
   is
   begin
      if Index > Item.Signer_Count or else not X509C.Is_Present (Signer)
        or else Content_Digest'Length = 0
      then
         return Missing_Input;
      end if;

      declare
         S         : Signer_Record renames Item.Signers (Index);
         Signed    : constant Boolean := Has_Signed_Attributes (Item, Index);
         Key_Kind  : constant CryptoLib.X509.Public_Key_Algorithm :=
           X509C.Public_Key_Algorithm_Of (Signer);
         Key       : constant Octets := X509C.Public_Key (Signer);
         Signature : constant Octets := Bytes (Item, S.Signature);
         Kind      : Scheme;
         Named     : Digest_Algorithm;
      begin
         if S.Digest = Unknown_Digest then
            return Unsupported_Algorithm;
         end if;
         if Natural (Content_Digest'Length) /= Digest_Length (S.Digest) then
            return Digest_Mismatch;
         end if;

         if Signed then
            if Bytes (Item, S.Message_Digest) /= Content_Digest then
               return Digest_Mismatch;
            end if;
            if Bytes (Item, S.Content_Type) /= Bytes (Item, Item.Content_OID)
            then
               return Content_Type_Mismatch;
            end if;
         end if;

         Classify (Item.Data, S.Signature_OID, Kind, Named);
         if Named /= Unknown_Digest and then Named /= S.Digest then
            return Algorithm_Mismatch;
         end if;

         declare
            --  The signed attributes as signed: the same octets with the
            --  SET tag in place of the [0] that carried them (RFC 5652 5.4).
            To_Be_Signed : Octets := Bytes (Item, S.Signed_Attrs);
         begin
            if Signed then
               To_Be_Signed (To_Be_Signed'First) := 16#31#;
            end if;

            case Kind is
               when PKCS1 | ECDSA =>
                  if (Kind = PKCS1) /= (Key_Kind = CryptoLib.X509.RSA) then
                     return Algorithm_Mismatch;
                  end if;
                  declare
                     Digest_Kind : constant CryptoLib.RSA.Digest_Algorithm :=
                       (case S.Digest is
                           when SHA1   => CryptoLib.RSA.SHA1_Digest,
                           when SHA256 => CryptoLib.RSA.SHA256_Digest,
                           when SHA384 => CryptoLib.RSA.SHA384_Digest,
                           when others => CryptoLib.RSA.SHA512_Digest);
                  begin
                     return Map
                       (X509S.Verify_Digest_With_Key
                          (Digest     =>
                             (if Signed then Digest_Of (S.Digest, To_Be_Signed)
                              else Content_Digest),
                           Kind       => Digest_Kind,
                           Signature  => Signature,
                           Key_Kind   => Key_Kind,
                           Public_Key => Key));
                  end;

               when PSS | EdDSA =>
                  if not Signed then
                     return Unsupported_Algorithm;
                  end if;
                  return Map
                    (X509S.Verify_With_Key
                       (Signed     => To_Be_Signed,
                        Signature  => Signature,
                        Algorithm  =>
                          (if Kind = PSS then CryptoLib.X509.RSASSA_PSS
                           else CryptoLib.X509.Ed25519_Signature),
                        Key_Kind   => Key_Kind,
                        Public_Key => Key,
                        Parameters => Bytes (Item, S.Signature_Parms)));

               when Unknown =>
                  return Unsupported_Algorithm;
            end case;
         end;
      end;
   end Verify_Signer;

end CryptoLib.CMS;
