mod feature;
mod layer;
mod registry;
mod terminal;

use feature::Feature;

macro_rules! declare_features {
    ($($feature:ident),* $(,)?) => {
        $(mod $feature;)*
        static FEATURES: &[&dyn Feature] = &[$(&$feature::FEATURE),*];
    };
}

declare_features!(inventory, metadata);

pub(crate) use layer::run;
