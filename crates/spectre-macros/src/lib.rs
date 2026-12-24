use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Fields, Ident, Meta, parse_macro_input};

/// Derives a companion fieldless phase enum and implements `spectre::HasPhase`.
///
/// By default, an enum `Foo` generates `FooPhase` with the same visibility and
/// `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]`.
///
/// # Attributes
///
/// - `#[phase(name = CustomPhase)]` on the enum overrides the generated phase enum name.
/// - `#[terminal]` on one or more variants marks those variants as terminal states in
///   `HasPhase::is_terminal`.
///
/// # Example
///
/// ```
/// use spectre::HasPhase;
/// use spectre_macros::Phase;
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, Phase)]
/// enum Order {
///     Draft { items: u32 },
///     Submitted,
///     #[terminal]
///     Shipped,
/// }
///
/// let order = Order::Draft { items: 2 };
/// assert_eq!(order.phase(), OrderPhase::Draft);
/// assert!(!order.is_terminal());
/// assert!(Order::Shipped.is_terminal());
/// assert_eq!(OrderPhase::ALL.len(), 3);
/// ```
#[proc_macro_derive(Phase, attributes(phase, terminal))]
pub fn derive_phase(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_derive_phase(input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

fn expand_derive_phase(input: DeriveInput) -> syn::Result<TokenStream2> {
    let data_enum = match &input.data {
        Data::Enum(data) => data,
        Data::Struct(data) => {
            return Err(syn::Error::new_spanned(
                data.struct_token,
                "#[derive(Phase)] can only be derived for enums",
            ));
        }
        Data::Union(data) => {
            return Err(syn::Error::new_spanned(
                data.union_token,
                "#[derive(Phase)] can only be derived for enums",
            ));
        }
    };

    let mut custom_name: Option<Ident> = None;

    for attr in &input.attrs {
        if attr.path().is_ident("terminal") {
            return Err(syn::Error::new_spanned(
                attr,
                "`#[terminal]` is only valid on enum variants",
            ));
        }
        if attr.path().is_ident("phase") {
            let mut parsed_any = false;
            attr.parse_nested_meta(|meta| {
                parsed_any = true;
                if meta.path.is_ident("name") {
                    if custom_name.is_some() {
                        return Err(meta.error("duplicate `name` argument in `#[phase(...)]`"));
                    }
                    let value = meta.value()?;
                    let ident: Ident = value.parse().map_err(|_| {
                        syn::Error::new(
                            value.span(),
                            "expected an identifier in `#[phase(name = <Ident>)]`",
                        )
                    })?;
                    custom_name = Some(ident);
                    Ok(())
                } else {
                    Err(meta.error("expected `name = <Ident>` in `#[phase(...)]`"))
                }
            })?;
            if !parsed_any {
                return Err(syn::Error::new_spanned(
                    attr,
                    "expected `name = <Ident>` in `#[phase(...)]`",
                ));
            }
        }
    }

    let enum_ident = &input.ident;
    let phase_ident = custom_name.unwrap_or_else(|| format_ident!("{enum_ident}Phase"));
    let vis = &input.vis;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let mut phase_variants = Vec::with_capacity(data_enum.variants.len());
    let mut phase_arms = Vec::with_capacity(data_enum.variants.len());
    let mut terminal_patterns = Vec::new();

    for variant in &data_enum.variants {
        let mut is_terminal = false;
        for attr in &variant.attrs {
            if attr.path().is_ident("phase") {
                return Err(syn::Error::new_spanned(
                    attr,
                    "`#[phase(...)]` is only valid on the enum, not on variants",
                ));
            }
            if attr.path().is_ident("terminal") {
                if !matches!(attr.meta, Meta::Path(_)) {
                    return Err(syn::Error::new_spanned(
                        attr,
                        "`#[terminal]` does not take any arguments",
                    ));
                }
                if is_terminal {
                    return Err(syn::Error::new_spanned(
                        attr,
                        "duplicate `#[terminal]` attribute on variant",
                    ));
                }
                is_terminal = true;
            }
        }

        let var_ident = &variant.ident;
        let pattern = variant_pattern(var_ident, &variant.fields);

        phase_variants.push(var_ident);
        phase_arms.push(quote! { #pattern => #phase_ident::#var_ident, });
        if is_terminal {
            terminal_patterns.push(pattern);
        }
    }

    let phase_body = if phase_arms.is_empty() {
        quote! { match *self {} }
    } else {
        quote! {
            match self {
                #(#phase_arms)*
            }
        }
    };

    let terminal_body = if terminal_patterns.is_empty() {
        quote! { false }
    } else {
        quote! { matches!(self, #(#terminal_patterns)|*) }
    };

    Ok(quote! {
        #[allow(missing_docs)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #vis enum #phase_ident {
            #(#phase_variants,)*
        }

        impl #phase_ident {
            /// All phase variants declared on the machine state enum.
            pub const ALL: &'static [Self] = &[#(Self::#phase_variants),*];
        }

        impl #impl_generics ::spectre::HasPhase for #enum_ident #ty_generics #where_clause {
            type Phase = #phase_ident;

            fn phase(&self) -> Self::Phase {
                #phase_body
            }

            fn is_terminal(&self) -> bool {
                #terminal_body
            }
        }
    })
}

fn variant_pattern(var_ident: &Ident, fields: &Fields) -> TokenStream2 {
    match fields {
        Fields::Unit => quote! { Self::#var_ident },
        Fields::Unnamed(_) => quote! { Self::#var_ident(..) },
        Fields::Named(_) => quote! { Self::#var_ident { .. } },
    }
}

#[proc_macro_derive(SmtEnum)]
pub fn derive_smt_enum(input: TokenStream) -> TokenStream {
    expand_derive_smt_enum(parse_macro_input!(input as DeriveInput))
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

fn expand_derive_smt_enum(input: DeriveInput) -> syn::Result<TokenStream2> {
    let Data::Enum(data_enum) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(SmtEnum)] can only be derived for unit enums",
        ));
    };
    if data_enum.variants.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(SmtEnum)] requires at least one variant",
        ));
    }
    let (mut to_arms, mut from_arms) = (Vec::new(), Vec::new());
    for (idx, variant) in data_enum.variants.iter().enumerate() {
        if !matches!(variant.fields, Fields::Unit) {
            return Err(syn::Error::new_spanned(
                variant,
                "#[derive(SmtEnum)] only supports unit variants without fields",
            ));
        }
        let v = &variant.ident;
        to_arms.push(quote! { Self::#v => #idx, });
        from_arms.push(quote! { #idx => ::core::option::Option::Some(Self::#v), });
    }
    let (count, ident) = (data_enum.variants.len(), &input.ident);
    let (ig, tg, wc) = input.generics.split_for_impl();
    Ok(quote! {
        impl #ig ::spectre::smt::SmtEnum for #ident #tg #wc {
            const COUNT: usize = #count;
            fn to_discriminant(self) -> usize { match self { #(#to_arms)* } }
            fn from_discriminant(d: usize) -> ::core::option::Option<Self> { match d { #(#from_arms)* _ => ::core::option::Option::None } }
        }
    })
}

#[proc_macro_derive(SmtState)]
pub fn derive_smt_state(input: TokenStream) -> TokenStream {
    expand_derive_smt_state(parse_macro_input!(input as DeriveInput))
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

fn expand_derive_smt_state(input: DeriveInput) -> syn::Result<TokenStream2> {
    let Data::Struct(syn::DataStruct {
        fields: Fields::Named(named),
        ..
    }) = &input.data
    else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(SmtState)] requires a struct with named fields",
        ));
    };
    if named.named.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(SmtState)] requires at least one field",
        ));
    }
    let (mut schema, mut concrete, mut sym_inits, mut sym_ex) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for field in &named.named {
        let f = field.ident.as_ref().expect("named field");
        let (name, ty) = (f.to_string(), &field.ty);
        schema.push(quote! { ::spectre::smt::SmtFieldSpec { name: ::std::string::String::from(#name), bounds: <#ty as ::spectre::smt::SmtField>::smt_bounds() } });
        concrete
            .push(quote! { (#name, <#ty as ::spectre::smt::SmtField>::smt_concrete(&self.#f)) });
        sym_inits.push(quote! { #f: <#ty as ::spectre::smt::SmtField>::smt_sym(#name) });
        sym_ex.push(quote! { (#name, <#ty as ::spectre::smt::SmtField>::smt_expr(&self.#f)) });
    }
    let ident = &input.ident;
    let (ig, tg, wc) = input.generics.split_for_impl();
    Ok(quote! {
        impl #ig ::spectre::smt::SmtState for #ident #tg #wc {
            fn field_schema() -> ::std::vec::Vec<::spectre::smt::SmtFieldSpec> { ::std::vec![#(#schema),*] }
            fn extract_concrete(&self) -> ::std::vec::Vec<(&'static str, i128)> { ::std::vec![#(#concrete),*] }
            fn symbolic() -> Self { Self { #(#sym_inits,)* } }
            fn extract_symbolic(&self) -> ::std::vec::Vec<(&'static str, ::spectre::smt::__internal::SymInt)> { ::std::vec![#(#sym_ex),*] }
        }
    })
}

#[proc_macro_derive(SmtEvent)]
pub fn derive_smt_event(input: TokenStream) -> TokenStream {
    expand_derive_smt_event(parse_macro_input!(input as DeriveInput))
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

fn expand_derive_smt_event(input: DeriveInput) -> syn::Result<TokenStream2> {
    let Data::Enum(data_enum) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(SmtEvent)] can only be derived for enums",
        ));
    };
    let mut items = Vec::with_capacity(data_enum.variants.len());
    for variant in &data_enum.variants {
        let (v, vname) = (&variant.ident, variant.ident.to_string());
        let (mut params, mut inits) = (Vec::new(), Vec::new());
        let event = match &variant.fields {
            Fields::Unit => quote! { Self::#v },
            Fields::Named(named) => {
                for field in &named.named {
                    let f = field.ident.as_ref().expect("named field");
                    let (p, ty) = (format!("__smt_ev_{vname}__{f}"), &field.ty);
                    params.push(quote! { ::spectre::smt::SmtFieldSpec { name: ::std::string::String::from(#p), bounds: <#ty as ::spectre::smt::SmtField>::smt_bounds() } });
                    inits.push(quote! { #f: <#ty as ::spectre::smt::SmtField>::smt_sym(#p) });
                }
                quote! { Self::#v { #(#inits,)* } }
            }
            Fields::Unnamed(unnamed) => {
                for (i, field) in unnamed.unnamed.iter().enumerate() {
                    let (p, ty) = (format!("__smt_ev_{vname}__{i}"), &field.ty);
                    params.push(quote! { ::spectre::smt::SmtFieldSpec { name: ::std::string::String::from(#p), bounds: <#ty as ::spectre::smt::SmtField>::smt_bounds() } });
                    inits.push(quote! { <#ty as ::spectre::smt::SmtField>::smt_sym(#p) });
                }
                quote! { Self::#v(#(#inits),*) }
            }
        };
        items.push(quote! { ::spectre::smt::SymbolicEvent { name: ::std::string::String::from(#vname), params: ::std::vec![#(#params),*], event: #event } });
    }
    let ident = &input.ident;
    let (ig, tg, wc) = input.generics.split_for_impl();
    Ok(quote! {
        impl #ig ::spectre::smt::SmtEvent for #ident #tg #wc {
            fn symbolic_events() -> ::std::vec::Vec<::spectre::smt::SymbolicEvent<Self>> { ::std::vec![#(#items),*] }
        }
    })
}

/// Derives a heterogeneous [`spectre::Machine`] wrapper from an enum whose variants
/// each wrap a [`spectre::Machine`] type.
///
/// For an enum `Service { Client(ClientMachine), Order(OrderMachine), Ledger(LedgerMachine) }`,
/// this generates:
/// - `ServicePhase` (`Clone, Debug, PartialEq, Eq, Hash`)
/// - `ServiceState` (`Clone, Debug, PartialEq, Eq, Hash`) + `impl spectre::HasPhase`
/// - `ServiceEvent` (`Clone, Debug, PartialEq, Eq, Hash`)
/// - `ServiceEffect` (`Clone, Debug, PartialEq, Eq`)
/// - `ServiceCtx` (`Clone, Default`) with one snake_case field per variant
/// - `impl spectre::Machine for Service` dispatching matching `(State::V(s), Event::V(e))`
///   pairs to `M::transition(s, e, &ctx.v)` and returning `None` on variant mismatches.
///
/// Plug `Service` directly into `spectre::System<Service>` to compose arbitrary topologies
/// (including multiple instances of each role) over a single deterministic `Network` engine.
#[proc_macro_derive(Machine)]
pub fn derive_machine(input: TokenStream) -> TokenStream {
    expand_derive_machine(parse_macro_input!(input as DeriveInput))
        .unwrap_or_else(|e| e.to_compile_error())
        .into()
}

fn to_snake_case(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len() + 4);
    let chars: Vec<char> = ident.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
                if prev.is_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_uppercase() && next_lower)
                {
                    out.push('_');
                }
            }
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn expand_derive_machine(input: DeriveInput) -> syn::Result<TokenStream2> {
    let Data::Enum(data_enum) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(Machine)] can only be derived for enums",
        ));
    };
    if data_enum.variants.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "#[derive(Machine)] requires at least one variant",
        ));
    }

    let enum_ident = &input.ident;
    let vis = &input.vis;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let phase_ident = format_ident!("{enum_ident}Phase");
    let state_ident = format_ident!("{enum_ident}State");
    let event_ident = format_ident!("{enum_ident}Event");
    let effect_ident = format_ident!("{enum_ident}Effect");
    let ctx_ident = format_ident!("{enum_ident}Ctx");

    let mut var_idents = Vec::with_capacity(data_enum.variants.len());
    let mut var_tys = Vec::with_capacity(data_enum.variants.len());
    let mut field_idents = Vec::with_capacity(data_enum.variants.len());

    for variant in &data_enum.variants {
        let Fields::Unnamed(unnamed) = &variant.fields else {
            return Err(syn::Error::new_spanned(
                variant,
                "#[derive(Machine)] variants must be single-field tuple variants like `Order(OrderMachine)`",
            ));
        };
        if unnamed.unnamed.len() != 1 {
            return Err(syn::Error::new_spanned(
                unnamed,
                "#[derive(Machine)] variants must wrap exactly one `Machine` type",
            ));
        }
        let ty = &unnamed.unnamed[0].ty;
        let v = &variant.ident;
        let field = format_ident!("{}", to_snake_case(&v.to_string()), span = v.span());
        var_idents.push(v);
        var_tys.push(ty);
        field_idents.push(field);
    }

    let mismatch_arm = if var_idents.len() > 1 {
        quote! { _ => ::core::option::Option::None, }
    } else {
        quote! {}
    };

    Ok(quote! {
        #[allow(missing_docs)]
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        #vis enum #phase_ident #impl_generics #where_clause {
            #(#var_idents(<<#var_tys as ::spectre::Machine>::State as ::spectre::HasPhase>::Phase),)*
        }

        #[allow(missing_docs)]
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        #vis enum #state_ident #impl_generics #where_clause {
            #(#var_idents(<#var_tys as ::spectre::Machine>::State),)*
        }

        impl #impl_generics ::spectre::HasPhase for #state_ident #ty_generics #where_clause {
            type Phase = #phase_ident #ty_generics;

            fn phase(&self) -> Self::Phase {
                match self {
                    #(Self::#var_idents(s) => #phase_ident::#var_idents(::spectre::HasPhase::phase(s)),)*
                }
            }

            fn is_terminal(&self) -> bool {
                match self {
                    #(Self::#var_idents(s) => ::spectre::HasPhase::is_terminal(s),)*
                }
            }
        }

        #[allow(missing_docs)]
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        #vis enum #event_ident #impl_generics #where_clause {
            #(#var_idents(<#var_tys as ::spectre::Machine>::Event),)*
        }

        #[allow(missing_docs)]
        #[derive(Clone, Debug, PartialEq, Eq)]
        #vis enum #effect_ident #impl_generics #where_clause {
            #(#var_idents(<#var_tys as ::spectre::Machine>::Effect),)*
        }

        #[allow(missing_docs)]
        #[derive(Clone, Default)]
        #vis struct #ctx_ident #impl_generics #where_clause {
            #(pub #field_idents: <#var_tys as ::spectre::Machine>::Ctx,)*
        }

        impl #impl_generics ::spectre::Machine for #enum_ident #ty_generics #where_clause {
            type State = #state_ident #ty_generics;
            type Event = #event_ident #ty_generics;
            type Effect = #effect_ident #ty_generics;
            type Ctx = #ctx_ident #ty_generics;

            fn transition(
                state: &Self::State,
                event: &Self::Event,
                ctx: &Self::Ctx,
            ) -> ::core::option::Option<(Self::State, ::std::vec::Vec<Self::Effect>)> {
                match (state, event) {
                    #(
                        (#state_ident::#var_idents(s), #event_ident::#var_idents(e)) => {
                            <#var_tys as ::spectre::Machine>::transition(s, e, &ctx.#field_idents)
                                .map(|(next, effects)| (
                                    #state_ident::#var_idents(next),
                                    effects.into_iter().map(#effect_ident::#var_idents).collect(),
                                ))
                        }
                    )*
                    #mismatch_arm
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::{expand_derive_machine, expand_derive_phase};

    fn expand_err(tokens: proc_macro2::TokenStream) -> String {
        let input: syn::DeriveInput = syn::parse2(tokens).expect("valid rust item");
        expand_derive_phase(input)
            .expect_err("expected derive error")
            .to_string()
    }

    fn expand_machine_err(tokens: proc_macro2::TokenStream) -> String {
        let input: syn::DeriveInput = syn::parse2(tokens).expect("valid rust item");
        expand_derive_machine(input)
            .expect_err("expected derive(Machine) error")
            .to_string()
    }

    #[test]
    fn machine_rejects_invalid_inputs() {
        assert!(
            expand_machine_err(quote! { struct S { a: A } }).contains("only be derived for enums")
        );
        assert!(expand_machine_err(quote! { enum Empty {} }).contains("at least one variant"));
        assert!(
            expand_machine_err(quote! { enum Unit { A } }).contains("single-field tuple variants")
        );
        assert!(
            expand_machine_err(quote! { enum Pair { A(X, Y) } })
                .contains("exactly one `Machine` type")
        );
    }

    #[test]
    fn rejects_struct() {
        let err = expand_err(quote! {
            struct NotAnEnum {
                x: u32,
            }
        });
        assert!(err.contains("only be derived for enums"), "{err}");
    }

    #[test]
    fn rejects_union() {
        let err = expand_err(quote! {
            union AlsoNotAnEnum {
                a: u32,
                b: f32,
            }
        });
        assert!(err.contains("only be derived for enums"), "{err}");
    }

    #[test]
    fn rejects_malformed_phase_attr() {
        let err = expand_err(quote! {
            #[phase(unknown = Foo)]
            enum BadAttr {
                A,
            }
        });
        assert!(err.contains("expected `name = <Ident>`"), "{err}");

        let err = expand_err(quote! {
            #[phase()]
            enum EmptyAttr {
                A,
            }
        });
        assert!(err.contains("expected `name = <Ident>`"), "{err}");

        let err = expand_err(quote! {
            #[phase(name = "StringNotIdent")]
            enum BadNameValue {
                A,
            }
        });
        assert!(err.contains("expected an identifier"), "{err}");

        let err = expand_err(quote! {
            #[phase(name = First, name = Second)]
            enum DuplicateName {
                A,
            }
        });
        assert!(err.contains("duplicate `name`"), "{err}");
    }

    #[test]
    fn rejects_misplaced_or_malformed_terminal_attr() {
        let err = expand_err(quote! {
            #[terminal]
            enum TerminalOnEnum {
                A,
            }
        });
        assert!(err.contains("only valid on enum variants"), "{err}");

        let err = expand_err(quote! {
            enum TerminalWithArgs {
                #[terminal(true)]
                A,
            }
        });
        assert!(err.contains("does not take any arguments"), "{err}");

        let err = expand_err(quote! {
            enum PhaseOnVariant {
                #[phase(name = Bad)]
                A,
            }
        });
        assert!(err.contains("only valid on the enum"), "{err}");
    }
}
