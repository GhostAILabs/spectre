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

#[cfg(test)]
mod tests {
    use quote::quote;

    use super::expand_derive_phase;

    fn expand_err(tokens: proc_macro2::TokenStream) -> String {
        let input: syn::DeriveInput = syn::parse2(tokens).expect("valid rust item");
        expand_derive_phase(input)
            .expect_err("expected derive error")
            .to_string()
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
