use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use quote::{format_ident, quote};
use syn::{
    Data, DeriveInput, Expr, ExprLit, Fields, GenericArgument, Ident, Lit, Meta, PathArguments,
    Token, Type, UnOp, parse_macro_input, punctuated::Punctuated,
};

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
        schema.push(quote! { ::spectre::smt::SmtFieldSpec::new(#name, <#ty as ::spectre::smt::SmtField>::smt_bounds()) });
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
            fn extract_symbolic(&self) -> ::std::vec::Vec<(&'static str, ::spectre::__private::SymInt)> { ::std::vec![#(#sym_ex),*] }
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
                    params.push(quote! { ::spectre::smt::SmtFieldSpec::new(#p, <#ty as ::spectre::smt::SmtField>::smt_bounds()) });
                    inits.push(quote! { #f: <#ty as ::spectre::smt::SmtField>::smt_sym(#p) });
                }
                quote! { Self::#v { #(#inits,)* } }
            }
            Fields::Unnamed(unnamed) => {
                for (i, field) in unnamed.unnamed.iter().enumerate() {
                    let (p, ty) = (format!("__smt_ev_{vname}__{i}"), &field.ty);
                    params.push(quote! { ::spectre::smt::SmtFieldSpec::new(#p, <#ty as ::spectre::smt::SmtField>::smt_bounds()) });
                    inits.push(quote! { <#ty as ::spectre::smt::SmtField>::smt_sym(#p) });
                }
                quote! { Self::#v(#(#inits),*) }
            }
        };
        items.push(quote! { ::spectre::smt::SymbolicEvent::new(#vname, ::std::vec![#(#params),*], #event) });
    }
    let ident = &input.ident;
    let (ig, tg, wc) = input.generics.split_for_impl();
    Ok(quote! {
        impl #ig ::spectre::smt::SmtEvent for #ident #tg #wc {
            fn symbolic_events() -> ::std::vec::Vec<::spectre::smt::SymbolicEvent<Self>> { ::std::vec![#(#items),*] }
        }
    })
}

/// Derives a heterogeneous `spectre::Machine` wrapper from an enum whose variants
/// each wrap a `spectre::Machine` type.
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

/// Derives [`spectre::EventSpace`] for an `enum` or `struct` by enumerating the
/// deterministic Cartesian product of all variants and fields.
///
/// Fields without `#[domain(...)]` delegate to `<FieldType as spectre::EventSpace>::all_events()`.
/// Unbounded types such as `u32` or `String` do not implement `EventSpace` and therefore fail to
/// compile unless annotated with an explicit `#[domain(...)]`.
///
/// # Attributes
///
/// - `#[domain(1..=3)]` or `#[domain(0..4)]` — bounded range of values for a field.
/// - `#[domain(1, 2, 5)]`, `#[domain("a", "b")]`, or `#[domain(Priority::High, Priority::Low)]` —
///   explicit list of values for a field (string literals convert into `String` via `Into`).
///
/// # Example
///
/// ```
/// use spectre::EventSpace as _;
/// use spectre_macros::EventSpace;
///
/// #[derive(Debug, Clone, PartialEq, Eq, EventSpace)]
/// enum OrderEvent {
///     Submit {
///         #[domain(1..=2)]
///         qty: u32,
///         express: bool,
///     },
///     Cancel,
/// }
///
/// assert_eq!(OrderEvent::all_events().len(), 5);
/// ```
#[proc_macro_derive(EventSpace, attributes(domain))]
pub fn derive_event_space(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_derive_event_space(input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

fn expand_derive_event_space(input: DeriveInput) -> syn::Result<TokenStream2> {
    for attr in &input.attrs {
        if attr.path().is_ident("domain") {
            return Err(syn::Error::new_spanned(
                attr,
                "`#[domain(...)]` is only valid on struct or enum variant fields",
            ));
        }
    }

    let type_params: Vec<Ident> = input
        .generics
        .type_params()
        .map(|tp| tp.ident.clone())
        .collect();
    let type_param_set: std::collections::HashSet<Ident> = type_params.iter().cloned().collect();
    let mut needs_event_space = std::collections::HashSet::new();
    let mut needs_clone = std::collections::HashSet::new();

    let body = match &input.data {
        Data::Union(data) => {
            return Err(syn::Error::new_spanned(
                data.union_token,
                "#[derive(EventSpace)] cannot be derived for unions",
            ));
        }
        Data::Struct(data_struct) => {
            record_generic_bounds(
                &data_struct.fields,
                &type_param_set,
                &mut needs_event_space,
                &mut needs_clone,
            );
            expand_event_fields(&data_struct.fields, quote! { Self })?
        }
        Data::Enum(data_enum) => {
            if data_enum.variants.is_empty() {
                return Err(syn::Error::new_spanned(
                    data_enum.enum_token,
                    "#[derive(EventSpace)] cannot be derived for empty enums with zero variants",
                ));
            }
            let mut blocks = Vec::with_capacity(data_enum.variants.len());
            for variant in &data_enum.variants {
                for attr in &variant.attrs {
                    if attr.path().is_ident("domain") {
                        return Err(syn::Error::new_spanned(
                            attr,
                            "`#[domain(...)]` is only valid on struct or enum variant fields",
                        ));
                    }
                }
                record_generic_bounds(
                    &variant.fields,
                    &type_param_set,
                    &mut needs_event_space,
                    &mut needs_clone,
                );
                let var_ident = &variant.ident;
                let block = expand_event_fields(&variant.fields, quote! { Self::#var_ident })?;
                blocks.push(block);
            }
            quote! { #(#blocks)* }
        }
    };

    let ident = &input.ident;
    let mut generics = input.generics.clone();
    if !needs_event_space.is_empty() || !needs_clone.is_empty() {
        let where_clause = generics.make_where_clause();
        for tp in &type_params {
            let need_es = needs_event_space.contains(tp);
            let need_cl = needs_clone.contains(tp);
            match (need_es, need_cl) {
                (true, true) => where_clause
                    .predicates
                    .push(syn::parse_quote!(#tp: ::spectre::EventSpace + ::core::clone::Clone)),
                (true, false) => where_clause
                    .predicates
                    .push(syn::parse_quote!(#tp: ::spectre::EventSpace)),
                (false, true) => where_clause
                    .predicates
                    .push(syn::parse_quote!(#tp: ::core::clone::Clone)),
                (false, false) => {}
            }
        }
    }
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    Ok(quote! {
        impl #impl_generics ::spectre::EventSpace for #ident #ty_generics #where_clause {
            #[allow(clippy::clone_on_copy, unused_mut)]
            fn all_events() -> ::std::vec::Vec<Self> {
                let mut __out = ::std::vec::Vec::new();
                #body
                assert!(
                    !__out.is_empty(),
                    "EventSpace for `{}` produced an empty event space",
                    stringify!(#ident)
                );
                __out
            }
        }
    })
}

fn expand_event_fields(fields: &Fields, constructor: TokenStream2) -> syn::Result<TokenStream2> {
    match fields {
        Fields::Unit => Ok(quote! {
            __out.push(#constructor);
        }),
        Fields::Named(named) if named.named.is_empty() => Ok(quote! {
            __out.push(#constructor {});
        }),
        Fields::Unnamed(unnamed) if unnamed.unnamed.is_empty() => Ok(quote! {
            __out.push(#constructor());
        }),
        Fields::Named(named) => {
            let field_list: Vec<_> = named.named.iter().collect();
            let count = field_list.len();
            let mut dom_bindings = Vec::with_capacity(count);
            let mut dom_idents = Vec::with_capacity(count);
            let mut val_idents = Vec::with_capacity(count);
            let mut field_inits = Vec::with_capacity(count);

            for (idx, field) in field_list.iter().enumerate() {
                let field_ident = field.ident.as_ref().ok_or_else(|| {
                    syn::Error::new_spanned(field, "expected named field identifier")
                })?;
                let dom_ident = format_ident!("__dom_{idx}");
                let val_ident = format_ident!("__val_{idx}");
                let dom_init = build_field_domain(field)?;
                let field_ty = &field.ty;
                let field_label = field_ident.to_string();
                dom_bindings.push(quote! {
                    let #dom_ident: ::std::vec::Vec<#field_ty> = #dom_init;
                    assert!(
                        !#dom_ident.is_empty(),
                        "EventSpace field `{}` produced an empty domain",
                        #field_label
                    );
                });
                if count == 1 {
                    field_inits.push(quote! { #field_ident: #val_ident });
                } else {
                    field_inits
                        .push(quote! { #field_ident: ::core::clone::Clone::clone(#val_ident) });
                }
                dom_idents.push(dom_ident);
                val_idents.push(val_ident);
            }

            let mut loop_body = quote! {
                __out.push(#constructor { #(#field_inits),* });
            };
            for idx in (0..count).rev() {
                let dom_ident = &dom_idents[idx];
                let val_ident = &val_idents[idx];
                loop_body = if count == 1 {
                    quote! {
                        for #val_ident in #dom_ident {
                            #loop_body
                        }
                    }
                } else {
                    quote! {
                        for #val_ident in &#dom_ident {
                            #loop_body
                        }
                    }
                };
            }

            Ok(quote! {
                {
                    #(#dom_bindings)*
                    #loop_body
                }
            })
        }
        Fields::Unnamed(unnamed) => {
            let field_list: Vec<_> = unnamed.unnamed.iter().collect();
            let count = field_list.len();
            let mut dom_bindings = Vec::with_capacity(count);
            let mut dom_idents = Vec::with_capacity(count);
            let mut val_idents = Vec::with_capacity(count);
            let mut field_args = Vec::with_capacity(count);

            for (idx, field) in field_list.iter().enumerate() {
                let dom_ident = format_ident!("__dom_{idx}");
                let val_ident = format_ident!("__val_{idx}");
                let dom_init = build_field_domain(field)?;
                let field_ty = &field.ty;
                let field_label = format!("<tuple field {idx}>");
                dom_bindings.push(quote! {
                    let #dom_ident: ::std::vec::Vec<#field_ty> = #dom_init;
                    assert!(
                        !#dom_ident.is_empty(),
                        "EventSpace field `{}` produced an empty domain",
                        #field_label
                    );
                });
                if count == 1 {
                    field_args.push(quote! { #val_ident });
                } else {
                    field_args.push(quote! { ::core::clone::Clone::clone(#val_ident) });
                }
                dom_idents.push(dom_ident);
                val_idents.push(val_ident);
            }

            let mut loop_body = quote! {
                __out.push(#constructor(#(#field_args),*));
            };
            for idx in (0..count).rev() {
                let dom_ident = &dom_idents[idx];
                let val_ident = &val_idents[idx];
                loop_body = if count == 1 {
                    quote! {
                        for #val_ident in #dom_ident {
                            #loop_body
                        }
                    }
                } else {
                    quote! {
                        for #val_ident in &#dom_ident {
                            #loop_body
                        }
                    }
                };
            }

            Ok(quote! {
                {
                    #(#dom_bindings)*
                    #loop_body
                }
            })
        }
    }
}

fn build_field_domain(field: &syn::Field) -> syn::Result<TokenStream2> {
    let mut domain_attr: Option<&syn::Attribute> = None;
    for attr in &field.attrs {
        if attr.path().is_ident("domain") {
            if domain_attr.is_some() {
                return Err(syn::Error::new_spanned(
                    attr,
                    "duplicate `#[domain(...)]` attribute on field",
                ));
            }
            domain_attr = Some(attr);
        }
    }

    let field_ty = &field.ty;
    let Some(attr) = domain_attr else {
        return Ok(quote! { <#field_ty as ::spectre::EventSpace>::all_events() });
    };

    let list = match &attr.meta {
        Meta::List(list) => list,
        _ => {
            return Err(syn::Error::new_spanned(
                attr,
                "`#[domain(...)]` requires a bounded range (e.g. `1..=3`) or comma-separated list of values",
            ));
        }
    };

    let exprs: Punctuated<Expr, Token![,]> = list.parse_args_with(Punctuated::parse_terminated)?;
    if exprs.is_empty() {
        return Err(syn::Error::new_spanned(
            attr,
            "`#[domain(...)]` must specify at least one value or a bounded range",
        ));
    }

    let field_label = field
        .ident
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "<tuple field>".to_string());
    let multi_item = exprs.len() > 1;
    let mut stmts = Vec::with_capacity(exprs.len());

    for expr in exprs {
        match expr {
            Expr::Range(range) => {
                if range.start.is_none() || range.end.is_none() {
                    return Err(syn::Error::new_spanned(
                        range,
                        "`#[domain(...)]` range must be bounded on both ends (e.g. `1..=3` or `0..4`)",
                    ));
                }
                if multi_item {
                    stmts.push(quote! {
                        {
                            #[allow(unused_imports)]
                            use ::spectre::__private::{DomainPushFallback as _, DomainPushUnique as _};
                            let mut __range_any = false;
                            let mut __dom_push = ::spectre::__private::DomainVec(&mut __tmp);
                            for __item in #range {
                                __range_any = true;
                                (&mut __dom_push).push_domain(__item);
                            }
                            assert!(
                                __range_any,
                                "#[domain(...)] range for field `{}` produced an empty domain",
                                #field_label
                            );
                        }
                    });
                } else {
                    stmts.push(quote! {
                        __tmp.extend(#range);
                        assert!(
                            !__tmp.is_empty(),
                            "#[domain(...)] range for field `{}` produced an empty domain",
                            #field_label
                        );
                    });
                }
            }
            other => {
                let item_expr = if is_numeric_literal_expr(&other) {
                    quote! { #other }
                } else {
                    quote! { ::core::convert::Into::<#field_ty>::into(#other) }
                };
                if multi_item {
                    stmts.push(quote! {
                        {
                            #[allow(unused_imports)]
                            use ::spectre::__private::{DomainPushFallback as _, DomainPushUnique as _};
                            let __item: #field_ty = #item_expr;
                            let mut __dom_push = ::spectre::__private::DomainVec(&mut __tmp);
                            (&mut __dom_push).push_domain(__item);
                        }
                    });
                } else {
                    stmts.push(quote! {
                        __tmp.push(#item_expr);
                    });
                }
            }
        }
    }

    Ok(quote! {
        {
            let mut __tmp: ::std::vec::Vec<#field_ty> = ::std::vec::Vec::new();
            #(#stmts)*
            __tmp
        }
    })
}

fn record_generic_bounds(
    fields: &Fields,
    type_params: &std::collections::HashSet<Ident>,
    needs_event_space: &mut std::collections::HashSet<Ident>,
    needs_clone: &mut std::collections::HashSet<Ident>,
) {
    if type_params.is_empty() {
        return;
    }
    let multi_field = fields.len() > 1;
    for field in fields {
        let has_domain = field.attrs.iter().any(|a| a.path().is_ident("domain"));
        if !has_domain {
            collect_type_params(&field.ty, type_params, needs_event_space);
        }
        if multi_field {
            collect_type_params(&field.ty, type_params, needs_clone);
        }
    }
}

fn collect_type_params(
    ty: &Type,
    type_params: &std::collections::HashSet<Ident>,
    out: &mut std::collections::HashSet<Ident>,
) {
    match ty {
        Type::Path(type_path) => {
            if type_path.qself.is_none()
                && type_path.path.leading_colon.is_none()
                && type_path.path.segments.len() == 1
            {
                if let Some(seg) = type_path.path.segments.first() {
                    if matches!(seg.arguments, PathArguments::None)
                        && type_params.contains(&seg.ident)
                    {
                        out.insert(seg.ident.clone());
                    }
                }
            }
            if let Some(qself) = &type_path.qself {
                collect_type_params(&qself.ty, type_params, out);
            }
            for seg in &type_path.path.segments {
                if let PathArguments::AngleBracketed(args) = &seg.arguments {
                    for arg in &args.args {
                        if let GenericArgument::Type(inner) = arg {
                            collect_type_params(inner, type_params, out);
                        }
                    }
                } else if let PathArguments::Parenthesized(args) = &seg.arguments {
                    for input in &args.inputs {
                        collect_type_params(input, type_params, out);
                    }
                    if let syn::ReturnType::Type(_, ret) = &args.output {
                        collect_type_params(ret, type_params, out);
                    }
                }
            }
        }
        Type::Reference(r) => collect_type_params(&r.elem, type_params, out),
        Type::Tuple(t) => {
            for elem in &t.elems {
                collect_type_params(elem, type_params, out);
            }
        }
        Type::Array(a) => collect_type_params(&a.elem, type_params, out),
        Type::Slice(s) => collect_type_params(&s.elem, type_params, out),
        Type::Paren(p) => collect_type_params(&p.elem, type_params, out),
        Type::Group(g) => collect_type_params(&g.elem, type_params, out),
        _ => {}
    }
}

fn is_numeric_literal_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(_) | Lit::Float(_),
            ..
        }) => true,
        Expr::Unary(unary) if matches!(unary.op, UnOp::Neg(_)) => {
            is_numeric_literal_expr(&unary.expr)
        }
        Expr::Paren(paren) => is_numeric_literal_expr(&paren.expr),
        Expr::Group(group) => is_numeric_literal_expr(&group.expr),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::{expand_derive_event_space, expand_derive_machine, expand_derive_phase};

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

    fn expand_event_space_err(tokens: proc_macro2::TokenStream) -> String {
        let input: syn::DeriveInput = syn::parse2(tokens).expect("valid rust item");
        expand_derive_event_space(input)
            .expect_err("expected derive(EventSpace) error")
            .to_string()
    }

    #[test]
    fn event_space_rejects_invalid_inputs_and_attrs() {
        assert!(
            expand_event_space_err(quote! { union U { a: u32, b: f32 } })
                .contains("cannot be derived for unions")
        );
        assert!(
            expand_event_space_err(quote! {
                #[domain(1..=2)]
                struct BadTop { x: u32 }
            })
            .contains("only valid on struct or enum variant fields")
        );
        assert!(
            expand_event_space_err(quote! {
                enum BadVariantAttr {
                    #[domain(1..=2)]
                    A(u32),
                }
            })
            .contains("only valid on struct or enum variant fields")
        );
        assert!(
            expand_event_space_err(quote! {
                struct DupAttr {
                    #[domain(1..=2)]
                    #[domain(3..=4)]
                    x: u32,
                }
            })
            .contains("duplicate `#[domain(...)]`")
        );
        assert!(
            expand_event_space_err(quote! {
                struct EmptyDomain {
                    #[domain()]
                    x: u32,
                }
            })
            .contains("at least one value")
        );
        assert!(
            expand_event_space_err(quote! {
                struct HalfOpen {
                    #[domain(1..)]
                    x: u32,
                }
            })
            .contains("bounded on both ends")
        );
        assert!(
            expand_event_space_err(quote! {
                struct HalfOpenStart {
                    #[domain(..=5)]
                    x: u32,
                }
            })
            .contains("bounded on both ends")
        );
        assert!(
            expand_event_space_err(quote! {
                enum EmptyEnum {}
            })
            .contains("empty enums with zero variants")
        );
    }

    #[test]
    fn event_space_collect_type_params_and_numeric_literal_edge_cases() {
        use std::collections::HashSet;

        use super::{collect_type_params, is_numeric_literal_expr};

        let type_params: HashSet<syn::Ident> = ["T", "U"]
            .into_iter()
            .map(|s| syn::Ident::new(s, proc_macro2::Span::call_site()))
            .collect();

        // Compound type forms containing `T`: Reference, Tuple, Array, Slice, Paren, Group.
        for ty_tokens in [
            quote! { &'static T },
            quote! { (T, bool) },
            quote! { [T; 2] },
            quote! { [T] },
            quote! { (T) },
            quote! { ::std::option::Option<T> },
        ] {
            let desc = ty_tokens.to_string();
            let ty: syn::Type = syn::parse2(ty_tokens).expect("valid type");
            let mut out = HashSet::new();
            collect_type_params(&ty, &type_params, &mut out);
            assert!(
                out.contains(&syn::Ident::new("T", proc_macro2::Span::call_site())),
                "expected T in {desc}"
            );
            assert_eq!(out.len(), 1);
        }

        // Type::Group wrapping `T`.
        let group_ty = syn::Type::Group(syn::TypeGroup {
            group_token: syn::token::Group::default(),
            elem: Box::new(syn::parse_quote!(T)),
        });
        let mut group_out = HashSet::new();
        collect_type_params(&group_ty, &type_params, &mut group_out);
        assert!(group_out.contains(&syn::Ident::new("T", proc_macro2::Span::call_site())));

        // Qualified associated type `<U as Helper>::T` must collect `U` from qself, NOT `T` from
        // the associated item segment; leading-colon `::T` must NOT be treated as a type param.
        let qself_ty: syn::Type = syn::parse_quote!(<U as Helper>::T);
        let mut qself_out = HashSet::new();
        collect_type_params(&qself_ty, &type_params, &mut qself_out);
        assert!(qself_out.contains(&syn::Ident::new("U", proc_macro2::Span::call_site())));
        assert!(!qself_out.contains(&syn::Ident::new("T", proc_macro2::Span::call_site())));

        let leading_colon_ty: syn::Type = syn::parse_quote!(::T);
        let mut lc_out = HashSet::new();
        collect_type_params(&leading_colon_ty, &type_params, &mut lc_out);
        assert!(lc_out.is_empty());

        // Single-segment generic path `T<bool>` has angle-bracketed args, not a bare type param.
        let parameterized_ty: syn::Type = syn::parse_quote!(T<bool>);
        let mut param_out = HashSet::new();
        collect_type_params(&parameterized_ty, &type_params, &mut param_out);
        assert!(param_out.is_empty());

        // Numeric literal detection: int, float, unary neg, paren, group -> true; non-neg unary
        // (`!0`) and non-numeric literals -> false.
        assert!(is_numeric_literal_expr(&syn::parse_quote!(42)));
        assert!(is_numeric_literal_expr(&syn::parse_quote!(1.5)));
        assert!(is_numeric_literal_expr(&syn::parse_quote!(-7)));
        assert!(is_numeric_literal_expr(&syn::parse_quote!((-7))));
        assert!(!is_numeric_literal_expr(&syn::parse_quote!(!0)));
        assert!(!is_numeric_literal_expr(&syn::parse_quote!("abc")));
        let group_expr = syn::Expr::Group(syn::ExprGroup {
            attrs: Vec::new(),
            group_token: syn::token::Group::default(),
            expr: Box::new(syn::parse_quote!(-3)),
        });
        assert!(is_numeric_literal_expr(&group_expr));
    }
}
